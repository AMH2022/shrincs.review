// DynamoDB adapter for Table. Structured conditions (ports.ts `Condition`) are compiled to expressions with
// placeholder names/values only, so attribute names never need escaping by callers.
import { DynamoDBClient, GetItemCommand, PutItemCommand, QueryCommand, type QueryCommandOutput, ScanCommand, type ScanCommandOutput, UpdateItemCommand } from "@aws-sdk/client-dynamodb";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import type { Condition, Item, ScannableTable } from "../ports.ts";
import { httpStatus, type SdkClient } from "./sdk.ts";

/** Closed classification of DynamoDB SDK and adapter error kinds. */
export type DynamoDbErrorKind =
  | "conditional_check_failed"
  | "transaction_canceled"
  | "resource_not_found"
  | "throttled"
  | "validation"
  | "empty_update"
  | "marshal_failed"
  | "unmarshal_failed"
  | "unknown";

/** Typed DynamoDB operation error carrying operation context, classified kind, and original cause. */
export class DynamoDbOperationError extends Schema.TaggedError<DynamoDbOperationError>()(
  "Lambda.DynamoDbOperationError",
  {
    operation: Schema.String,
    table: Schema.String,
    kind: Schema.Literals([
      "conditional_check_failed",
      "transaction_canceled",
      "resource_not_found",
      "throttled",
      "validation",
      "empty_update",
      "marshal_failed",
      "unmarshal_failed",
      "unknown",
    ]),
    status: Schema.optionalKey(Schema.Number),
    cause: Schema.Defect(),
  },
) {}

/** Classifies a DynamoDB SDK error by error name and HTTP status code. */
export function classifyDynamoDbError(error: unknown): DynamoDbErrorKind {
  const status = httpStatus(error);
  const name =
    typeof error === "object" && error !== null && "name" in error && typeof error.name === "string"
      ? error.name
      : undefined;
  if (name === "ConditionalCheckFailedException") return "conditional_check_failed";
  if (name === "TransactionCanceledException") return "transaction_canceled";
  if (name === "ResourceNotFoundException") return "resource_not_found";
  if (
    name === "ProvisionedThroughputExceededException"
    || name === "ThrottlingException"
    || name === "RequestLimitExceeded"
    || status === 429
  ) {
    return "throttled";
  }
  if (name === "ValidationException") return "validation";
  return "unknown";
}

function toDynamoDbOperationError(
  operation: string,
  table: string,
  cause: unknown,
  kind: DynamoDbErrorKind = classifyDynamoDbError(cause),
): DynamoDbOperationError {
  const status = httpStatus(cause);
  return new DynamoDbOperationError({
    operation,
    table,
    kind,
    ...(status !== undefined ? { status } : {}),
    cause,
  });
}

function sendDynamoDbCommand<A>(
  operation: string,
  table: string,
  run: () => Promise<A>,
): Effect.Effect<A, DynamoDbOperationError> {
  return Effect.tryPromise({
    try: run,
    catch: (cause) => toDynamoDbOperationError(operation, table, cause),
  });
}

// Promise callers inspect the exact original SDK, marshaling, or validation errors.
function runDynamoDbPromise<A>(effect: Effect.Effect<A, DynamoDbOperationError>): Promise<A> {
  return Effect.runPromise(effect.pipe(Effect.mapError((error) => error.cause)));
}

export type AttributeValue =
  | { S: string } | { N: string } | { BOOL: boolean } | { NULL: true } | { L: AttributeValue[] } | { M: Record<string, AttributeValue> };

export function marshal(v: unknown): AttributeValue {
  if (v === null || v === undefined) return { NULL: true };
  if (typeof v === "string") return { S: v };
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new Error("dynamodb: non-finite number");
    return { N: String(v) };
  }
  if (typeof v === "boolean") return { BOOL: v };
  if (Array.isArray(v)) return { L: v.map(marshal) };
  if (typeof v === "object") return { M: marshalItem(v as Item) };
  throw new Error(`dynamodb: cannot store ${typeof v}`);
}

export function marshalItem(item: Item): Record<string, AttributeValue> {
  const out: Record<string, AttributeValue> = {};
  for (const [k, v] of Object.entries(item)) if (v !== undefined) out[k] = marshal(v);
  return out;
}

export function unmarshal(a: Record<string, unknown>): unknown {
  if ("S" in a) return a.S;
  if ("N" in a) return Number(a.N);
  if ("BOOL" in a) return a.BOOL;
  if ("NULL" in a) return null;
  if ("L" in a) return (a.L as Record<string, unknown>[]).map(unmarshal);
  if ("M" in a) return unmarshalItem(a.M as Record<string, Record<string, unknown>>);
  if ("SS" in a) return a.SS;
  if ("NS" in a) return (a.NS as string[]).map(Number);
  throw new Error("dynamodb: unsupported attribute type");
}

export function unmarshalItem(rec: Record<string, Record<string, unknown>>): Item {
  const out: Item = {};
  for (const [k, v] of Object.entries(rec)) out[k] = unmarshal(v);
  return out;
}

class Expr {
  readonly names: Record<string, string> = {};
  readonly values: Record<string, AttributeValue> = {};
  private n = 0;
  name(attr: string): string {
    const p = `#n${this.n++}`;
    this.names[p] = attr;
    return p;
  }
  value(v: unknown): string {
    const p = `:v${this.n++}`;
    this.values[p] = marshal(v);
    return p;
  }
}

export function conditionExpression(cond: Condition | undefined, e: Expr): string | undefined {
  if (!cond) return undefined;
  const parts: string[] = [];
  for (const a of cond.notExists ?? []) parts.push(`attribute_not_exists(${e.name(a)})`);
  for (const a of cond.exists ?? []) parts.push(`attribute_exists(${e.name(a)})`);
  for (const [a, v] of Object.entries(cond.equals ?? {})) parts.push(`${e.name(a)} = ${e.value(v)}`);
  return parts.length ? parts.join(" AND ") : undefined;
}

export interface QueryOptions {
  /** Optional GSI/LSI name; omit to query the base table primary key. */
  indexName?: string;
  /** Exact-equality key condition attributes (partition key, and optional sort key). */
  keyEquals: Record<string, unknown>;
  /** Optional upper bound on returned items; omit for unbounded full pagination. */
  limit?: number;
  consistentRead?: boolean;
  scanIndexForward?: boolean;
}

/** Table port supporting both Scan and indexed Query pagination. */
export interface QueryableTable extends ScannableTable {
  query(table: string, opts: QueryOptions): Promise<Item[]>;
}

/** Effect-first DynamoDB table operations with typed DynamoDbOperationError failures. */
export interface DynamoTableEffect {
  getEffect(table: string, key: Item): Effect.Effect<Item | undefined, DynamoDbOperationError>;
  putEffect(table: string, item: Item, cond?: Condition): Effect.Effect<boolean, DynamoDbOperationError>;
  updateEffect(
    table: string,
    key: Item,
    change: { set?: Item; add?: Record<string, number>; remove?: string[] },
    cond?: Condition,
  ): Effect.Effect<Item | undefined, DynamoDbOperationError>;
  scanEffect(table: string, opts?: { limit?: number }): Effect.Effect<Item[], DynamoDbOperationError>;
  queryEffect(table: string, opts: QueryOptions): Effect.Effect<Item[], DynamoDbOperationError>;
}

/** Builds Effect-first DynamoDB table operations backed by the given SDK client. */
export function makeDynamoTableEffect(client: SdkClient = new DynamoDBClient({})): DynamoTableEffect {
  const getEffect = Effect.fn("DynamoTable.get")(function* (table: string, key: Item) {
    const marshaledKey = yield* Effect.try({
      try: () => marshalItem(key),
      catch: (cause) => toDynamoDbOperationError("DynamoTable.get", table, cause, "marshal_failed"),
    });
    const r = yield* sendDynamoDbCommand(
      "DynamoTable.get",
      table,
      () => client.send(new GetItemCommand({ TableName: table, Key: marshaledKey, ConsistentRead: true })),
    );
    if (!r.Item) return undefined;
    return yield* Effect.try({
      try: () => unmarshalItem(r.Item as Record<string, Record<string, unknown>>),
      catch: (cause) => toDynamoDbOperationError("DynamoTable.get", table, cause, "unmarshal_failed"),
    });
  });

  const putEffect = Effect.fn("DynamoTable.put")(
    function* (table: string, item: Item, cond?: Condition) {
      const prepared = yield* Effect.try({
        try: () => {
          const e = new Expr();
          const ConditionExpression = conditionExpression(cond, e);
          return {
            Item: marshalItem(item),
            ConditionExpression,
            ExpressionAttributeNames: ConditionExpression ? e.names : undefined,
            ExpressionAttributeValues: ConditionExpression && Object.keys(e.values).length ? e.values : undefined,
          };
        },
        catch: (cause) => toDynamoDbOperationError("DynamoTable.put", table, cause, "marshal_failed"),
      });
      yield* sendDynamoDbCommand(
        "DynamoTable.put",
        table,
        () => client.send(new PutItemCommand({ TableName: table, ...prepared })),
      );
      return true;
    },
    Effect.catchIf((error: DynamoDbOperationError) => error.kind === "conditional_check_failed", () => Effect.succeed(false)),
  );

  const updateEffect = Effect.fn("DynamoTable.update")(
    function* (
      table: string,
      key: Item,
      change: { set?: Item; add?: Record<string, number>; remove?: string[] },
      cond?: Condition,
    ) {
      const e = new Expr();
      const clauses = yield* Effect.try({
        try: () => {
          const out: string[] = [];
          const set = Object.entries(change.set ?? {}).map(([a, v]) => `${e.name(a)} = ${e.value(v)}`);
          if (set.length) out.push(`SET ${set.join(", ")}`);
          const add = Object.entries(change.add ?? {}).map(([a, v]) => `${e.name(a)} ${e.value(v)}`);
          if (add.length) out.push(`ADD ${add.join(", ")}`);
          const rem = (change.remove ?? []).map((a) => e.name(a));
          if (rem.length) out.push(`REMOVE ${rem.join(", ")}`);
          return out;
        },
        catch: (cause) => toDynamoDbOperationError("DynamoTable.update", table, cause, "marshal_failed"),
      });
      if (!clauses.length) {
        return yield* toDynamoDbOperationError("DynamoTable.update", table, new Error("dynamodb: empty update"), "empty_update");
      }
      const prepared = yield* Effect.try({
        try: () => {
          const ConditionExpression = conditionExpression(cond, e);
          return {
            Key: marshalItem(key),
            UpdateExpression: clauses.join(" "),
            ConditionExpression,
            ExpressionAttributeNames: e.names,
            ExpressionAttributeValues: Object.keys(e.values).length ? e.values : undefined,
          };
        },
        catch: (cause) => toDynamoDbOperationError("DynamoTable.update", table, cause, "marshal_failed"),
      });
      const r = yield* sendDynamoDbCommand(
        "DynamoTable.update",
        table,
        () => client.send(new UpdateItemCommand({ TableName: table, ...prepared, ReturnValues: "ALL_NEW" })),
      );
      if (!r.Attributes) return {};
      return yield* Effect.try({
        try: () => unmarshalItem(r.Attributes as Record<string, Record<string, unknown>>),
        catch: (cause) => toDynamoDbOperationError("DynamoTable.update", table, cause, "unmarshal_failed"),
      });
    },
    Effect.catchIf((error: DynamoDbOperationError) => error.kind === "conditional_check_failed", () => Effect.succeed(undefined)),
  );

  const scanEffect = Effect.fn("DynamoTable.scan")(function* (table: string, opts: { limit?: number } = {}) {
    const limit = opts.limit ?? 10_000;
    type Page = Pick<ScanCommandOutput, "LastEvaluatedKey"> & { Items?: Parameters<typeof unmarshalItem>[0][] };
    const out: Item[] = [];
    let start: Page["LastEvaluatedKey"];
    do {
      const r = yield* sendDynamoDbCommand(
        "DynamoTable.scan",
        table,
        (): Promise<Page> => client.send(new ScanCommand({ TableName: table, ExclusiveStartKey: start })),
      );
      for (const it of r.Items ?? []) {
        if (out.length < limit) {
          const item = yield* Effect.try({
            try: () => unmarshalItem(it),
            catch: (cause) => toDynamoDbOperationError("DynamoTable.scan", table, cause, "unmarshal_failed"),
          });
          out.push(item);
        }
      }
      start = r.LastEvaluatedKey;
    } while (start && out.length < limit);
    return out;
  });

  const queryEffect = Effect.fn("DynamoTable.query")(function* (table: string, opts: QueryOptions) {
    const limit = opts.limit;
    const prepared = yield* Effect.try({
      try: () => {
        const e = new Expr();
        const parts = Object.entries(opts.keyEquals).map(([a, v]) => `${e.name(a)} = ${e.value(v)}`);
        if (!parts.length) throw new Error("dynamodb: empty query key");
        return {
          KeyConditionExpression: parts.join(" AND "),
          ExpressionAttributeNames: e.names,
          ExpressionAttributeValues: e.values,
        };
      },
      catch: (cause) => toDynamoDbOperationError("DynamoTable.query", table, cause, "marshal_failed"),
    });
    type Page = Pick<QueryCommandOutput, "LastEvaluatedKey"> & { Items?: Parameters<typeof unmarshalItem>[0][] };
    const out: Item[] = [];
    let start: Page["LastEvaluatedKey"];
    do {
      const r = yield* sendDynamoDbCommand(
        "DynamoTable.query",
        table,
        (): Promise<Page> => client.send(new QueryCommand({
          TableName: table,
          ...(opts.indexName !== undefined ? { IndexName: opts.indexName } : {}),
          ...prepared,
          ...(opts.consistentRead !== undefined ? { ConsistentRead: opts.consistentRead } : {}),
          ...(opts.scanIndexForward !== undefined ? { ScanIndexForward: opts.scanIndexForward } : {}),
          ExclusiveStartKey: start,
        })),
      );
      for (const it of r.Items ?? []) {
        if (limit === undefined || out.length < limit) {
          const item = yield* Effect.try({
            try: () => unmarshalItem(it),
            catch: (cause) => toDynamoDbOperationError("DynamoTable.query", table, cause, "unmarshal_failed"),
          });
          out.push(item);
        }
      }
      start = r.LastEvaluatedKey;
    } while (start && (limit === undefined || out.length < limit));
    return out;
  });

  return {
    getEffect,
    putEffect,
    updateEffect,
    scanEffect,
    queryEffect,
  };
}

/** DynamoDB adapter implementing the Table ports with Effect-first internals and Promise compatibility. */
export class DynamoTable implements QueryableTable, DynamoTableEffect {
  private readonly ops: DynamoTableEffect;

  readonly getEffect: DynamoTableEffect["getEffect"];
  readonly putEffect: DynamoTableEffect["putEffect"];
  readonly updateEffect: DynamoTableEffect["updateEffect"];
  readonly scanEffect: DynamoTableEffect["scanEffect"];
  readonly queryEffect: DynamoTableEffect["queryEffect"];

  constructor(client: SdkClient = new DynamoDBClient({})) {
    this.ops = makeDynamoTableEffect(client);
    this.getEffect = this.ops.getEffect;
    this.putEffect = this.ops.putEffect;
    this.updateEffect = this.ops.updateEffect;
    this.scanEffect = this.ops.scanEffect;
    this.queryEffect = this.ops.queryEffect;
  }

  get(table: string, key: Item): Promise<Item | undefined> {
    return runDynamoDbPromise(this.getEffect(table, key));
  }

  put(table: string, item: Item, cond?: Condition): Promise<boolean> {
    return runDynamoDbPromise(this.putEffect(table, item, cond));
  }

  update(table: string, key: Item, change: { set?: Item; add?: Record<string, number>; remove?: string[] }, cond?: Condition): Promise<Item | undefined> {
    return runDynamoDbPromise(this.updateEffect(table, key, change, cond));
  }

  /** Full Scan, following LastEvaluatedKey (additive, ADR 5037). */
  scan(table: string, opts: { limit?: number } = {}): Promise<Item[]> {
    return runDynamoDbPromise(this.scanEffect(table, opts));
  }

  /** Indexed Query, following LastEvaluatedKey completely unless `limit` is specified. */
  query(table: string, opts: QueryOptions): Promise<Item[]> {
    return runDynamoDbPromise(this.queryEffect(table, opts));
  }
}

export { Expr as ExpressionBuilder };
