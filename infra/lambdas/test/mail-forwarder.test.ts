import { describe, expect, it, vi } from "vitest";
import { describeCommand } from "../lib/aws/sdk.ts";
import { SesMailSender } from "../lib/aws/ses.ts";
import { silentLogger } from "../lib/env.ts";
import { FakeMailSender, MemoryObjectStore } from "../lib/fakes.ts";
import { locate, makeForwarder, type ForwarderConfig, type SesNotification, type SnsEvent } from "../mail-forwarder/handler.ts";
import { configFromEnv, REQUIRED_ENV } from "../mail-forwarder/main.ts";
import { firstAddress, parseMessage, rewriteForForward } from "../mail-forwarder/mime.ts";

const BUCKET = "shrincs-review-mail-097610387654";
const FROM = "forwarder@shrincs.review";
const TO = "owner@example.net";
const cfg: ForwarderConfig = { bucket: BUCKET, prefix: "inbound/", forwardTo: TO, forwardFrom: FROM, maxRawBytes: 10_000_000 };

// An SES-stored message: SES prepends Return-Path, Received and X-SES-* fields; the sender signed it with DKIM.
const ATTACHMENT = Buffer.from([0x25, 0x50, 0x44, 0x46, 0x00, 0xff, 0x80, 0x0a, 0x0d]).toString("base64");
const MULTIPART = [
  "Return-Path: <bounce+abc@mail.example.com>",
  "Received: from mail.example.com (mail.example.com [192.0.2.1])",
  " by inbound-smtp.us-east-1.amazonaws.com with SMTP id abc123",
  " for ops+alerts@shrincs.review;",
  " Wed, 09 Dec 2026 12:00:00 +0000 (UTC)",
  "X-SES-Spam-Verdict: PASS",
  "X-SES-Virus-Verdict: PASS",
  "X-SES-RECEIPT: AEFBQUFBQUFBQUFF",
  "X-SES-DKIM-SIGNATURE: a=rsa-sha256; q=dns/txt; b=xyz",
  "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=s1;",
  "\th=from:to:subject:date:message-id;",
  "\tbh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=AAAA",
  "ARC-Seal: i=1; a=rsa-sha256; d=example.com; s=arc; cv=none; b=BBBB",
  "Authentication-Results: mx.example.com; spf=pass",
  "From: Alice Example <alice@example.com>",
  "Sender: list-owner@example.com",
  "To: ops+alerts@shrincs.review",
  "Cc: bob@example.org",
  "Subject: =?UTF-8?B?w4RwZmVsIHVuZCBCaXJuZW4=?=",
  "Date: Wed, 09 Dec 2026 12:00:00 +0000",
  "Message-ID: <CAF123@mail.example.com>",
  "Disposition-Notification-To: alice@example.com",
  "MIME-Version: 1.0",
  'Content-Type: multipart/mixed; boundary="b1"',
  "",
  "--b1",
  "Content-Type: text/plain; charset=UTF-8",
  "Content-Transfer-Encoding: 8bit",
  "",
  "Hello,\r\nplease see the attached file.",
  "--b1",
  'Content-Type: application/pdf; name="a.pdf"',
  "Content-Transfer-Encoding: base64",
  'Content-Disposition: attachment; filename="a.pdf"',
  "",
  ATTACHMENT,
  "--b1--",
  "",
].join("\r\n");

function notification(over: Partial<SesNotification["receipt"]> = {}, mail: Partial<NonNullable<SesNotification["mail"]>> = {}): SesNotification {
  return {
    notificationType: "Received",
    mail: {
      messageId: "fixture-message-0001",
      source: "bounce+abc@mail.example.com",
      timestamp: "2026-12-09T12:00:01.000Z",
      destination: ["ops+alerts@shrincs.review"],
      commonHeaders: { from: ["Alice Example <alice@example.com>"], to: ["ops+alerts@shrincs.review"], subject: "Äpfel und Birnen", date: "Wed, 09 Dec 2026 12:00:00 +0000" },
      ...mail,
    },
    receipt: {
      recipients: ["ops+alerts@shrincs.review"],
      spamVerdict: { status: "PASS" },
      virusVerdict: { status: "PASS" },
      action: { type: "S3", bucketName: BUCKET, objectKeyPrefix: "inbound/", objectKey: "inbound/fixture-message-0001" },
      ...over,
    },
  };
}

const sns = (...ns: SesNotification[]): SnsEvent => ({ Records: ns.map((n, i) => ({ EventSource: "aws:sns", Sns: { MessageId: `m${i}`, Message: JSON.stringify(n) } })) });

function setup(raw: string | Buffer = MULTIPART, c: ForwarderConfig = cfg) {
  const store = new MemoryObjectStore();
  store.objects.set(`${BUCKET}/inbound/fixture-message-0001`, { body: Buffer.isBuffer(raw) ? raw : Buffer.from(raw, "latin1") });
  const mail = new FakeMailSender();
  const fwd = makeForwarder(c, { store, mail, log: silentLogger, now: () => new Date("2026-12-10T00:00:00Z") });
  return { store, mail, fwd };
}

const headerNames = (raw: Buffer) => parseMessage(raw).headers.map((h) => h.name);
const header = (raw: Buffer, name: string) => parseMessage(raw).headers.find((h) => h.name === name)?.value;
const bodyOf = (raw: Buffer) => parseMessage(raw).body;

describe("mail-forwarder: forwarding", () => {
  it("finishes each record in order and stops on the original send error without replaying earlier sends", async () => {
    const { store, mail, fwd } = setup();
    const error = Object.assign(new Error("slow down"), { name: "Throttling" });
    const send = vi.spyOn(mail, "sendRaw").mockResolvedValueOnce("first").mockRejectedValueOnce(error);
    const head = vi.spyOn(store, "head");
    const mixed = notification({ recipients: [FROM, "ops@shrincs.review"] });
    await expect(fwd(sns(mixed, notification(), notification()))).rejects.toBe(error);
    expect(head).toHaveBeenCalledTimes(2);
    expect(send).toHaveBeenCalledTimes(2);
    expect(send.mock.invocationCallOrder[0]!).toBeLessThan(head.mock.invocationCallOrder[1]!);
    expect(send.mock.calls[0]![0].destinations).toEqual([TO]);
  });

  it("records an exhausted daily SES quota instead of failing, so retries and the error alarm cannot loop", async () => {
    const { mail, fwd } = setup();
    const quota = Object.assign(new Error("Daily message quota exceeded."), { name: "Throttling" });
    const send = vi.spyOn(mail, "sendRaw").mockRejectedValue(quota);
    expect((await fwd(sns(notification(), notification()))).outcomes).toEqual(["quota-exhausted", "quota-exhausted"]);
    expect(send).toHaveBeenCalledTimes(2);
  });

  it("retries a send refused for the per-second rate, then forwards", async () => {
    const { mail, fwd } = setup();
    const rate = Object.assign(new Error("Maximum sending rate exceeded."), { name: "Throttling" });
    const send = vi.spyOn(mail, "sendRaw").mockRejectedValueOnce(rate).mockResolvedValueOnce("ok");
    expect((await fwd(sns(notification()))).outcomes).toEqual(["forwarded"]);
    expect(send).toHaveBeenCalledTimes(2);
  });

  it("re-sends the original as the forwarder with Reply-To = the original sender, body and attachments unchanged", async () => {
    const { mail, fwd } = setup();
    expect(await fwd(sns(notification()))).toEqual({ outcomes: ["forwarded"] });
    expect(mail.sent).toHaveLength(1);
    const s = mail.sent[0]!;
    expect(s.source).toBe(FROM);
    expect(s.destinations).toEqual([TO]);
    expect(header(s.raw, "from")).toBe(`"alice@example.com via shrincs.review" <${FROM}>`);
    expect(header(s.raw, "reply-to")).toBe("Alice Example <alice@example.com>");
    expect(header(s.raw, "subject")).toBe("=?UTF-8?B?w4RwZmVsIHVuZCBCaXJuZW4=?=");
    expect(header(s.raw, "to")).toBe("ops+alerts@shrincs.review");
    expect(header(s.raw, "cc")).toBe("bob@example.org");
    expect(header(s.raw, "date")).toBe("Wed, 09 Dec 2026 12:00:00 +0000");
    expect(header(s.raw, "content-type")).toBe('multipart/mixed; boundary="b1"');
    expect(header(s.raw, "x-original-message-id")).toBe("<CAF123@mail.example.com>");
    expect(header(s.raw, "x-shrincs-forwarded-from-key")).toBe(`s3://${BUCKET}/inbound/fixture-message-0001`);
    // Exactly one From, and nothing that breaks the new SES signature or leaks the recipient.
    const names = headerNames(s.raw);
    expect(names.filter((n) => n === "from")).toHaveLength(1);
    for (const n of ["return-path", "sender", "message-id", "dkim-signature", "arc-seal", "authentication-results", "disposition-notification-to"]) expect(names).not.toContain(n);
    expect(names.some((n) => n.startsWith("x-ses-"))).toBe(false);
    expect(s.raw.toString("latin1")).not.toContain("bh=47DEQ"); // the folded DKIM continuation lines went too
    expect(bodyOf(s.raw).equals(bodyOf(Buffer.from(MULTIPART, "latin1")))).toBe(true);
  });

  it("uses the original Reply-To when the sender set one", async () => {
    const { mail, fwd } = setup(MULTIPART.replace("Sender: list-owner@example.com", "Reply-To: Team <team@example.com>"));
    await fwd(sns(notification()));
    expect(header(mail.sent[0]!.raw, "reply-to")).toBe("Team <team@example.com>");
  });

  it("falls back to the envelope sender when there is no From", async () => {
    const { mail, fwd } = setup("To: ops@shrincs.review\nSubject: hi\n\nbody\n");
    await fwd(sns(notification({}, { commonHeaders: { subject: "hi" } })));
    const s = mail.sent[0]!;
    expect(header(s.raw, "reply-to")).toBe("bounce+abc@mail.example.com");
    expect(header(s.raw, "from")).toBe(`"bounce+abc@mail.example.com via shrincs.review" <${FROM}>`);
    expect(s.raw.toString("latin1")).toMatch(/\n\nbody\n$/); // LF-only messages keep their line ends
  });

  it("keeps 8-bit header and body bytes exactly", async () => {
    const raw = Buffer.concat([Buffer.from("From: =?ISO-8859-1?Q?J=F6rg?= <j@example.com>\r\nSubject: caf\xe9\r\n\r\n", "latin1"), Buffer.from([0, 1, 0xfe, 0xff, 0x0d, 0x0a])]);
    const { mail, fwd } = setup(raw);
    await fwd(sns(notification()));
    const s = mail.sent[0]!.raw;
    expect(s.toString("latin1")).toContain("Subject: caf\xe9\r\n");
    expect(bodyOf(s).equals(Buffer.from([0, 1, 0xfe, 0xff, 0x0d, 0x0a]))).toBe(true);
  });

  it("keeps SES spam verdict FAIL in S3 and spends no sending quota, S3 head/get, or virus notices on it (SEC-32)", async () => {
    const { store, mail, fwd } = setup(Buffer.alloc(20_000_000, 0x61));
    const head = vi.spyOn(store, "head");
    expect((await fwd(sns(notification({ spamVerdict: { status: "FAIL" }, virusVerdict: { status: "FAIL" } })))).outcomes).toEqual(["dropped-spam"]);
    expect(mail.sent).toHaveLength(0);
    expect(head).not.toHaveBeenCalled();
    expect(store.gets).toBe(0);
  });

  it("drops DMARC FAIL with p=reject before S3 download and tags/emits original auth when SPF/DKIM/DMARC fail (SEC-32)", async () => {
    // DMARC fail + p=reject -> dropped without S3 read or SES send.
    const rej = setup();
    const head = vi.spyOn(rej.store, "head");
    expect((await rej.fwd(sns(notification({
      spfVerdict: { status: "FAIL" },
      dkimVerdict: { status: "FAIL" },
      dmarcVerdict: { status: "FAIL" },
      dmarcPolicy: "reject",
    })))).outcomes).toEqual(["dropped-dmarc"]);
    expect(head).not.toHaveBeenCalled();
    expect(rej.store.gets).toBe(0);
    expect(rej.mail.sent).toHaveLength(0);

    // SPF fail (without DMARC reject) -> forwards with [UNVERIFIED-SENDER] prefix and X-Shrincs-Original-Auth header.
    const unverified = setup("From: Alice <alice@example.com>\r\nSubject: Hello\r\n\r\nbody\r\n");
    expect((await unverified.fwd(sns(notification({
      spfVerdict: { status: "FAIL" },
      dkimVerdict: { status: "PASS" },
      dmarcVerdict: { status: "NONE" },
    })))).outcomes).toEqual(["forwarded"]);
    const s = unverified.mail.sent[0]!;
    expect(header(s.raw, "subject")).toBe("[UNVERIFIED-SENDER] Hello");
    expect(header(s.raw, "x-shrincs-original-auth")).toBe("spf=fail; dkim=pass; dmarc=none");
  });

  it("strips bare CR bytes and drops Resent-* headers (SEC-32)", () => {
    const raw = Buffer.from([
      "From: Alice <alice@example.com>",
      "Subject: test\rBcc: smuggled@evil.example",
      "Resent-From: spoof@evil.example",
      "Resent-Sender: spoof@evil.example",
      "Resent-To: victim@example.net",
      "Resent-Cc: victim2@example.net",
      "Resent-Bcc: hidden@evil.example",
      "Resent-Reply-To: evil@evil.example",
      "Resent-Message-ID: <resent@evil.example>",
      "",
      "body",
    ].join("\n"), "latin1");
    const parsed = parseMessage(raw);
    expect(parsed.headers.some((h) => h.raw.includes("\r"))).toBe(false);
    const out = rewriteForForward(raw, { forwardFrom: FROM, via: "via shrincs.review" });
    const names = headerNames(out.raw);
    for (const h of ["resent-from", "resent-sender", "resent-to", "resent-cc", "resent-bcc", "resent-reply-to", "resent-message-id", "bcc"]) {
      expect(names).not.toContain(h);
    }
    expect(out.raw.toString("latin1").split("\n\n")[0]).not.toContain("\r");
  });

  it("cannot be tricked into header injection through the From display name", () => {
    const out = rewriteForForward(Buffer.from('From: "x\\" <evil@example.com>\r\nBcc: victim@example.com\r\n\r\nb'), { forwardFrom: FROM, via: "via shrincs.review" });
    const names = headerNames(out.raw);
    expect(names.filter((n) => n === "from")).toHaveLength(1);
    expect(names).not.toContain("bcc");
  });
});

describe("mail-forwarder: notices instead of the original", () => {
  it("too large for SES: a notice with the S3 location, without downloading the object", async () => {
    const { store, mail, fwd } = setup(Buffer.alloc(2_000_000, 0x61), { ...cfg, maxRawBytes: 1_000_000 });
    expect((await fwd(sns(notification()))).outcomes).toEqual(["notice-too-large"]);
    expect(store.gets).toBe(0);
    const s = mail.sent[0]!;
    expect(s.destinations).toEqual([TO]);
    expect(header(s.raw, "subject")).toBe(`=?UTF-8?B?${Buffer.from("[not forwarded: too large for SES] Äpfel und Birnen").toString("base64")}?=`);
    expect(header(s.raw, "reply-to")).toBe("alice@example.com");
    const text = Buffer.from(bodyOf(s.raw).toString("latin1").replace(/\r\n/g, ""), "base64").toString("utf8");
    expect(text).toContain(`aws s3 cp s3://${BUCKET}/inbound/fixture-message-0001 ./message.eml`);
    expect(text).toContain("2000000 bytes");
  });

  it("too large after the rewrite: a notice", async () => {
    const big = `${MULTIPART}${"x".repeat(1500)}`;
    const { store, mail, fwd } = setup(big, { ...cfg, maxRawBytes: 1024 }); // head check passes (< max + 4 KiB)
    expect((await fwd(sns(notification()))).outcomes).toEqual(["notice-too-large"]);
    expect(store.gets).toBe(1);
    expect(mail.sent).toHaveLength(1);
  });

  it("SES rejects the message permanently: a notice; throttling: the invocation fails and is retried", async () => {
    const a = setup();
    a.mail.reject = ["MessageRejected"];
    expect((await a.fwd(sns(notification()))).outcomes).toEqual(["notice-rejected"]);
    expect(a.mail.sent).toHaveLength(1);
    const b = setup();
    b.mail.reject = ["Throttling"];
    await expect(b.fwd(sns(notification()))).rejects.toThrow(/Throttling/);
  });

  it("propagates a rejected notice without generating another notice", async () => {
    const { mail, fwd } = setup();
    const error = Object.assign(new Error("notice failed"), { name: "MessageRejected" });
    const send = vi.spyOn(mail, "sendRaw").mockRejectedValueOnce({ name: "MessageRejected" }).mockRejectedValueOnce(error);
    await expect(fwd(sns(notification()))).rejects.toBe(error);
    expect(send).toHaveBeenCalledTimes(2);
    expect(send.mock.calls[1]![0].raw.toString("latin1")).not.toContain(ATTACHMENT);
  });

  it("virus FAIL: a notice only, the original is never read", async () => {
    const { store, mail, fwd } = setup();
    expect((await fwd(sns(notification({ virusVerdict: { status: "FAIL" } })))).outcomes).toEqual(["notice-virus"]);
    expect(store.gets).toBe(0);
    expect(mail.sent[0]!.raw.toString("latin1")).not.toContain(ATTACHMENT);
  });

  it("notices retry sending-rate throttling and degrade cleanly to quota-exhausted on daily quota errors (SEC-32)", async () => {
    const a = setup();
    const rate = Object.assign(new Error("Maximum sending rate exceeded."), { name: "Throttling" });
    const sendA = vi.spyOn(a.mail, "sendRaw").mockRejectedValueOnce(rate).mockResolvedValueOnce("ok");
    expect((await a.fwd(sns(notification({ virusVerdict: { status: "FAIL" } })))).outcomes).toEqual(["notice-virus"]);
    expect(sendA).toHaveBeenCalledTimes(2);

    const b = setup();
    const quota = Object.assign(new Error("Daily message quota exceeded."), { name: "Throttling" });
    vi.spyOn(b.mail, "sendRaw").mockRejectedValue(quota);
    expect((await b.fwd(sns(notification({ virusVerdict: { status: "FAIL" } })))).outcomes).toEqual(["quota-exhausted"]);
  });
});

describe("mail-forwarder: loops and refusals", () => {
  it("drops mail addressed only to the forwarder (bounces, replies) and mail that claims to be from it", async () => {
    const { mail, fwd } = setup();
    const r = await fwd(sns(notification({ recipients: [FROM] }), notification({}, { commonHeaders: { from: [`x <${FROM}>`] } }), notification({}, { source: FROM })));
    expect(r.outcomes).toEqual(["skipped-loop", "skipped-loop", "skipped-loop"]);
    expect(mail.sent).toHaveLength(0);
  });

  it("ignores other notification types and refuses objects outside the mail bucket/prefix", async () => {
    const { mail, fwd } = setup();
    expect((await fwd(sns({ notificationType: "AmazonSnsSubscriptionSucceeded" }))).outcomes).toEqual(["skipped-not-received"]);
    await expect(fwd(sns(notification({ action: { type: "S3", bucketName: "other-bucket", objectKey: "inbound/x" } })))).rejects.toThrow(/refusing/);
    await expect(fwd(sns(notification({ action: { type: "S3", bucketName: BUCKET, objectKey: "secrets/x" } })))).rejects.toThrow(/refusing/);
    await expect(fwd({ Records: [{ EventSource: "aws:sqs" }] })).rejects.toThrow(/SNS/);
    expect(mail.sent).toHaveLength(0);
  });

  it("a missing object fails the invocation (retried)", async () => {
    const { fwd } = setup();
    await expect(fwd(sns(notification({ action: { type: "S3", bucketName: BUCKET, objectKey: "inbound/nope" } })))).rejects.toThrow(/not found/);
  });

  it("locate: the S3 action's key, else prefix + messageId (an SNS action on the same rule)", () => {
    expect(locate(notification(), cfg)).toEqual({ bucket: BUCKET, key: "inbound/fixture-message-0001" });
    expect(locate(notification({ action: { type: "SNS" } }), cfg)).toEqual({ bucket: BUCKET, key: "inbound/fixture-message-0001" });
    expect(() => locate(notification({ action: { type: "SNS" } }, { messageId: "../x" }), cfg)).toThrow(/messageId/);
  });

  it("firstAddress handles display names, bare addresses and garbage", () => {
    expect(firstAddress('"A, B" <a@b.example>')).toBe("a@b.example");
    expect(firstAddress("a@b.example (A)")).toBe("a@b.example");
    expect(firstAddress("undisclosed-recipients:;")).toBeUndefined();
  });

  it("firstAddress refuses an address that is not printable ASCII (latin1 would turn U+010D U+010A into CR LF)", () => {
    expect(firstAddress("<a\u010d\u010aBcc:\u0120x@evil.example>")).toBeUndefined();
    expect(firstAddress("j\u00f6rg@b.example")).toBeUndefined();
  });
});

describe("mail-forwarder: configuration", () => {
  const env = { MAIL_BUCKET: BUCKET, FORWARD_TO: TO, FORWARD_FROM: FROM, AWS_REGION: "us-east-1", MAIL_PREFIX: "inbound/" };
  it("REQUIRED_ENV and defaults", () => {
    expect(REQUIRED_ENV).toEqual(["MAIL_BUCKET", "FORWARD_TO", "FORWARD_FROM", "AWS_REGION"]);
    expect(configFromEnv(env)).toEqual({ ...cfg });
    expect(configFromEnv({ ...env, MAIL_PREFIX: undefined }).prefix).toBe("");
  });
  it("refuses a recipient inside the receiving domain (mail loop), bad addresses and missing values", () => {
    expect(() => configFromEnv({ ...env, FORWARD_TO: "ops@shrincs.review" })).toThrow(/outside/);
    expect(() => configFromEnv({ ...env, FORWARD_TO: "a@x.shrincs.review" })).toThrow(/outside/);
    expect(() => configFromEnv({ ...env, FORWARD_TO: "<owner address>" })).toThrow(/plain email/);
    expect(() => configFromEnv({ ...env, FORWARD_TO: undefined })).toThrow(/FORWARD_TO/);
    expect(() => configFromEnv({ ...env, MAX_RAW_BYTES: "20000000" })).toThrow();
  });
});

describe("SesMailSender", () => {
  it("sends SendRawEmail with Source, Destinations and the raw bytes", async () => {
    const calls: { name: string; input: Record<string, unknown> }[] = [];
    const ses = new SesMailSender({ send: async (c: unknown) => (calls.push(describeCommand(c)), { MessageId: "0100-abc" }) });
    expect(await ses.sendRaw({ source: FROM, destinations: [TO], raw: Buffer.from("x") })).toBe("0100-abc");
    expect(calls).toEqual([{ name: "SendRawEmailCommand", input: { Source: FROM, Destinations: [TO], RawMessage: { Data: Buffer.from("x") } } }]);
  });
});
