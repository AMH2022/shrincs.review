// mail-forwarder core (ADR 5082). Triggered by the operator-created SNS topic that the SES receipt rule notifies
// (`shrincs-review-mail-inbound`); reads the raw message the rule's S3 action stored, and re-sends it through SES as
// a normal email from the forwarder address to one configured recipient, with Reply-To = the original sender.
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import * as Schedule from "effect/Schedule";
import type { Logger } from "../lib/env.ts";
import type { HeadableObjectStore, MailSender } from "../lib/ports.ts";
import { firstAddress, noticeMessage, rewriteForForward } from "./mime.ts";

export interface ForwarderConfig {
  /** The mail bucket (the only bucket the handler reads). */
  bucket: string;
  /** Key prefix of the receipt rule's S3 action ("" = none). */
  prefix: string;
  forwardTo: string;
  forwardFrom: string;
  /** Largest message SES SendRawEmail accepts (10 MB); bigger ones become a notice with the S3 location. */
  maxRawBytes: number;
}

export interface ForwarderPorts {
  store: HeadableObjectStore;
  mail: MailSender;
  log: Logger;
  now: () => Date;
}

/** The parts of an SES "Received" notification the forwarder reads. */
export interface SesNotification {
  notificationType?: string;
  mail?: {
    messageId?: string;
    source?: string;
    timestamp?: string;
    destination?: string[];
    commonHeaders?: { from?: string[]; to?: string[]; subject?: string; date?: string };
  };
  receipt?: {
    recipients?: string[];
    spamVerdict?: { status?: string };
    virusVerdict?: { status?: string };
    spfVerdict?: { status?: string };
    dkimVerdict?: { status?: string };
    dmarcVerdict?: { status?: string };
    dmarcPolicy?: string;
    action?: { type?: string; bucketName?: string; objectKey?: string; objectKeyPrefix?: string };
  };
}

export interface SnsEvent {
  Records?: { EventSource?: string; Sns?: { Message?: string; MessageId?: string } }[];
}

export type Outcome =
  | "forwarded"
  | "notice-too-large"
  | "notice-virus"
  | "notice-rejected"
  | "skipped-loop"
  | "skipped-not-received"
  | "dropped-spam"
  | "dropped-dmarc"
  | "quota-exhausted";

/** SES error codes that mean "this message will never be accepted", so retrying is useless. */
const PERMANENT = new Set(["MessageRejected", "InvalidParameterValue", "InvalidParameterCombination"]);

/**
 * SES throttling, by message. The account's daily quota is small (sandbox: 200 a day, 1 a second). Throwing on an
 * exhausted quota made every later message fail the Lambda, retry, and trip the forwarder's error alarm, whose own
 * email then needed the same quota (production 2026-12-10..15). The message stays in S3 either way.
 */
const isDailyQuota = (e: unknown) => e instanceof Error && e.name === "Throttling" && /daily message quota/i.test(e.message);
const isSendRate = (e: unknown) => e instanceof Error && e.name === "Throttling" && /sending rate/i.test(e.message);
/** Up to three more tries, spaced past the 1-per-second sending rate. SES accepted nothing, so a retry is safe. */
const SEND_RATE_RETRY = Schedule.spaced("1100 millis");

export const VIA = "via shrincs.review";

/** Where the receipt rule stored the message: the S3 action's own location, else prefix + SES message ID. */
export function locate(n: SesNotification, cfg: Pick<ForwarderConfig, "bucket" | "prefix">): { bucket: string; key: string } {
  const a = n.receipt?.action;
  if (a?.type === "S3" && a.bucketName && a.objectKey) return { bucket: a.bucketName, key: a.objectKey };
  const id = n.mail?.messageId;
  if (!id || !/^[A-Za-z0-9-]{1,128}$/.test(id)) throw new Error("mail-forwarder: notification has no usable messageId");
  return { bucket: cfg.bucket, key: `${cfg.prefix}${id}` };
}

const lower = (s: string) => s.trim().toLowerCase();

export function makeForwarder(cfg: ForwarderConfig, ports: ForwarderPorts) {
  const self = lower(cfg.forwardFrom);

  const sendRaw = (raw: Buffer) => Effect.tryPromise({
    try: () => ports.mail.sendRaw({ source: cfg.forwardFrom, destinations: [cfg.forwardTo], raw }),
    catch: (error) => error,
  });

  const sendRawWithRetry = (raw: Buffer) =>
    Effect.result(sendRaw(raw).pipe(Effect.retry({ schedule: SEND_RATE_RETRY, times: 3, while: isSendRate })));

  function buildNotice(n: SesNotification, loc: { bucket: string; key: string }, reason: string, size?: number) {
    const h = n.mail?.commonHeaders ?? {};
    const replyTo = firstAddress(h.from?.[0] ?? "") ?? firstAddress(n.mail?.source ?? "");
    const verdict = (v?: { status?: string }) => v?.status ?? "n/a";
    const text = [
      `A message to ${(n.receipt?.recipients ?? n.mail?.destination ?? []).join(", ") || "(unknown)"} was received but not forwarded.`,
      "",
      `Reason:   ${reason}`,
      `From:     ${(h.from ?? []).join(", ") || "(none)"}`,
      `Subject:  ${h.subject ?? "(none)"}`,
      `Date:     ${h.date ?? n.mail?.timestamp ?? "(unknown)"}`,
      `Size:     ${size === undefined ? "(unknown)" : `${size} bytes`}`,
      `Spam:     ${verdict(n.receipt?.spamVerdict)}   Virus: ${verdict(n.receipt?.virusVerdict)}`,
      `Auth:     spf=${verdict(n.receipt?.spfVerdict)} dkim=${verdict(n.receipt?.dkimVerdict)} dmarc=${verdict(n.receipt?.dmarcVerdict)}`,
      "",
      "The raw message is kept in the mail bucket:",
      `  s3://${loc.bucket}/${loc.key}`,
      "Fetch it from the admin box with:",
      `  aws s3 cp s3://${loc.bucket}/${loc.key} ./message.eml`,
      "",
    ].join("\n");
    return noticeMessage({
      from: cfg.forwardFrom,
      to: cfg.forwardTo,
      replyTo,
      subject: `[not forwarded: ${reason}] ${(h.subject ?? "").replace(/[\r\n]+/g, " ")}`.trim(),
      text,
      date: ports.now(),
    });
  }

  const notice = Effect.fnUntraced(function* (
    n: SesNotification,
    loc: { bucket: string; key: string },
    reason: string,
    okOutcome: Outcome,
    size?: number,
  ): Effect.fn.Return<Outcome, unknown> {
    const sent = yield* sendRawWithRetry(buildNotice(n, loc, reason, size));
    if (Result.isSuccess(sent)) return okOutcome;
    if (isDailyQuota(sent.failure)) {
      ports.log.warn("mail-forwarder.quota-exhausted", { key: loc.key });
      return "quota-exhausted";
    }
    return yield* Effect.fail(sent.failure);
  });

  const forwardNotification = Effect.fnUntraced(function* (n: SesNotification): Effect.fn.Return<Outcome, unknown> {
    if (n.notificationType !== "Received") return "skipped-not-received";
    const loc = locate(n, cfg);
    if (loc.bucket !== cfg.bucket || !loc.key.startsWith(cfg.prefix)) {
      throw new Error(`mail-forwarder: refusing s3://${loc.bucket}/${loc.key} (outside the configured mail bucket/prefix)`);
    }
    // Loops: bounces and replies to the forwarder itself, and anything that claims to come from it.
    const recipients = (n.receipt?.recipients ?? n.mail?.destination ?? []).map(lower);
    if (recipients.length > 0 && recipients.every((r) => r === self)) return "skipped-loop";
    const fromAddrs = (n.mail?.commonHeaders?.from ?? []).map((f) => lower(firstAddress(f) ?? ""));
    if (fromAddrs.includes(self) || lower(n.mail?.source ?? "") === self) return "skipped-loop";

    // SEC-32: Short-circuit spam FIRST (before virus notices, S3 HEAD, or S3 GET) so spam never spends SES quota or bandwidth.
    if (n.receipt?.spamVerdict?.status === "FAIL") return "dropped-spam";

    // SEC-32: Honor DMARC p=reject before S3 download / forwarding to prevent DMARC laundering and quota DoS.
    const spfStatus = n.receipt?.spfVerdict?.status;
    const dkimStatus = n.receipt?.dkimVerdict?.status;
    const dmarcStatus = n.receipt?.dmarcVerdict?.status;
    if (dmarcStatus === "FAIL" && lower(n.receipt?.dmarcPolicy ?? "") === "reject") return "dropped-dmarc";

    if (n.receipt?.virusVerdict?.status === "FAIL") {
      return yield* notice(n, loc, "virus scan failed", "notice-virus");
    }
    const head = yield* Effect.tryPromise({ try: () => ports.store.head(loc.bucket, loc.key), catch: (error) => error });
    if (!head) return yield* Effect.fail(new Error(`mail-forwarder: s3://${loc.bucket}/${loc.key} not found`));
    // The rewrite changes the header size by well under 4 KiB; skip the download when it cannot fit anyway.
    if (head.size > cfg.maxRawBytes + 4096) {
      return yield* notice(n, loc, "too large for SES", "notice-too-large", head.size);
    }
    const raw = yield* Effect.tryPromise({ try: () => ports.store.get(loc.bucket, loc.key), catch: (error) => error });
    if (!raw) return yield* Effect.fail(new Error(`mail-forwarder: s3://${loc.bucket}/${loc.key} vanished`));

    const authFailed = spfStatus === "FAIL" || dkimStatus === "FAIL" || dmarcStatus === "FAIL";
    const hasAuthVerdict = spfStatus !== undefined || dkimStatus !== undefined || dmarcStatus !== undefined;
    const extra: Record<string, string> = { "X-Shrincs-Forwarded-From-Key": `s3://${loc.bucket}/${loc.key}` };
    if (hasAuthVerdict || authFailed) {
      extra["X-Shrincs-Original-Auth"] = `spf=${lower(spfStatus ?? "none")}; dkim=${lower(dkimStatus ?? "none")}; dmarc=${lower(dmarcStatus ?? "none")}`;
    }
    const out = rewriteForForward(raw, {
      forwardFrom: cfg.forwardFrom,
      via: VIA,
      envelopeSender: n.mail?.source,
      ...(authFailed ? { subjectPrefix: "[UNVERIFIED-SENDER] " } : {}),
      extra,
    });
    if (out.raw.length > cfg.maxRawBytes) {
      return yield* notice(n, loc, "too large for SES", "notice-too-large", raw.length);
    }
    // Only a rejection of the original can trigger a notice; never retry a send here.
    const sent = yield* sendRawWithRetry(out.raw);
    if (Result.isSuccess(sent)) return "forwarded";
    if (isDailyQuota(sent.failure)) {
      ports.log.warn("mail-forwarder.quota-exhausted", { key: loc.key });
      return "quota-exhausted";
    }
    const code = (sent.failure as Error).name;
    if (!PERMANENT.has(code)) return yield* Effect.fail(sent.failure);
    ports.log.warn("mail-forwarder.rejected", { code, key: loc.key });
    return yield* notice(n, loc, `rejected by SES (${code})`, "notice-rejected", raw.length);
  });

  return async (event: SnsEvent): Promise<{ outcomes: Outcome[] }> => {
    const records = Effect.forEach(event.Records ?? [], (r) => Effect.gen(function* () {
      if (r.EventSource !== "aws:sns" || typeof r.Sns?.Message !== "string") return yield* Effect.fail(new Error("mail-forwarder: expected an SNS record"));
      const message = r.Sns.Message;
      const n = yield* Effect.try({
        try: () => JSON.parse(message) as SesNotification,
        catch: () => new Error("mail-forwarder: SNS message is not JSON"),
      });
      const o = yield* forwardNotification(n);
      // No addresses in logs: the recipient is personal data, and senders are in the S3 object anyway.
      ports.log.info("mail-forwarder.done", { outcome: o, messageId: n.mail?.messageId, sns: r.Sns.MessageId });
      return o;
    }), { concurrency: 1 });
    return { outcomes: await Effect.runPromise(records) };
  };
}
