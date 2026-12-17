// The merge-train checker (ADR 5098), bundled as app/checker.js and run by shrincs-train-checker.service as
// shrincs-validate with no network. It listens on CHECKER_SOCKET and runs, for one batch tree at a time, exactly the
// record-group checks of ci.yml. It accepts only trees under WORK_DIR and a context file next to them.
import { chmodSync, existsSync, lstatSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { dirname, resolve } from "node:path";
import * as Cause from "effect/Cause";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";
import { runRecordGroupChecks } from "./checks.ts";

export class CheckerRequestError extends Schema.TaggedError<CheckerRequestError>()(
  "TrainChecker.RequestError",
  {
    message: Schema.String,
  },
) {}

const RawJsonObject = Schema.fromJsonString(Schema.Record(Schema.String, Schema.Unknown));
const decodeRawJsonObject = Schema.decodeUnknownResult(RawJsonObject);

export interface ValidatedCheckRequest {
  readonly tree: string;
  readonly context: string | null;
}

export const MAX_CHECKER_REQUEST_BYTES = 64 * 1024;

export function checkRequest(
  raw: string,
  workDir: string,
  contextDir: string = resolve(workDir, "..", "context"),
): Result.Result<ValidatedCheckRequest, CheckerRequestError> {
  return Result.gen(function* () {
    const r = yield* decodeRawJsonObject(raw).pipe(
      Result.mapError(() => new CheckerRequestError({ message: "invalid JSON request" })),
    );
    if (typeof r.tree !== "string") {
      return yield* Result.fail(new CheckerRequestError({ message: "tree must be a path" }));
    }
    const root = resolve(workDir);
    const tree = resolve(r.tree);
    const name = tree.slice(root.length + 1);
    if (dirname(tree) !== root || !/^(?:batch-[0-9a-f]{12}|batch-current)$/.test(name)) {
      return yield* Result.fail(new CheckerRequestError({ message: "tree must be WORK_DIR/batch-<sha12> or WORK_DIR/batch-current" }));
    }
    if (!existsSync(tree) || !lstatSync(tree).isDirectory()) {
      return yield* Result.fail(new CheckerRequestError({ message: "tree does not exist" }));
    }
    let context: string | null = null;
    if (r.context !== null && r.context !== undefined) {
      const expectedContext = resolve(contextDir, "implementer-context.json");
      if (typeof r.context !== "string" || resolve(r.context) !== expectedContext) {
        return yield* Result.fail(new CheckerRequestError({ message: "context must be CONTEXT_DIR/implementer-context.json" }));
      }
      context = resolve(r.context);
    }
    return { tree, context };
  });
}

export function serve(
  socket: string,
  workDir: string,
  env: Record<string, string>,
  contextDir: string = resolve(workDir, "..", "context"),
): Server {
  if (existsSync(socket)) rmSync(socket);
  const gate = Semaphore.makeUnsafe(1);
  const server = createServer((c) => {
    c.on("error", () => {});
    let buf = "";
    let bufBytes = 0;
    c.on("data", (d) => {
      bufBytes += d.length;
      if (bufBytes > MAX_CHECKER_REQUEST_BYTES) {
        c.destroy();
        return;
      }
      buf += d.toString("utf8");
      const nl = buf.indexOf("\n");
      if (nl < 0) return;
      const line = buf.slice(0, nl);
      buf = "";
      bufBytes = 0;

      const handleLine = Effect.gen(function* () {
        const req = yield* Effect.fromResult(checkRequest(line, workDir, contextDir));
        return yield* runRecordGroupChecks(req.tree, env, req.context);
      });

      const guarded = gate.withPermitsIfAvailable(1)(handleLine).pipe(
        Effect.map((opt) =>
          Option.isSome(opt)
            ? JSON.stringify(opt.value)
            : JSON.stringify({ error: "busy" }),
        ),
        Effect.catchTag("TrainChecker.RequestError", (e) =>
          Effect.succeed(JSON.stringify({ error: e.message.slice(0, 300) })),
        ),
        Effect.catchCauseIf(
          (cause) => !Cause.hasInterruptsOnly(cause),
          (cause) => Effect.succeed(JSON.stringify({ error: Cause.pretty(cause).slice(0, 300) })),
        ),
      );

      const fiber = Effect.runFork(guarded);
      const onClose = () => {
        fiber.interruptUnsafe();
      };
      c.once("close", onClose);
      fiber.addObserver((exit) => {
        c.removeListener("close", onClose);
        if (Exit.isSuccess(exit) && !c.destroyed) {
          c.end(`${exit.value}\n`);
        }
      });
    });
  });
  server.listen(socket, () => {
    chmodSync(socket, 0o660);
    console.log(JSON.stringify({ level: "info", msg: "checker.listening" }));
  });
  return server;
}

const checkerEnvConfig = Config.all({
  socket: Config.NonEmptyString("CHECKER_SOCKET"),
  workDir: Config.NonEmptyString("WORK_DIR"),
  contextDir: Config.option(Config.NonEmptyString("CONTEXT_DIR")),
});

if (process.argv[1] && /(?:checker-main\.ts|checker\.js)$/.test(process.argv[1])) {
  const { socket, workDir, contextDir } = Effect.runSync(checkerEnvConfig);
  const childEnv: Record<string, string> = { ...(process.env as Record<string, string>) };
  if (childEnv.SHRINCS_VALIDATE_CACHE === undefined && childEnv.HOME) {
    childEnv.SHRINCS_VALIDATE_CACHE = "1";
    childEnv.SHRINCS_VALIDATE_CACHE_DIR ??= resolve(childEnv.HOME, "validate-cache");
  }
  serve(socket, workDir, childEnv, Option.getOrUndefined(contextDir));
}
