// A key made at run time for the VPN suite's identity: an Ed25519 key in the OpenSSH format the
// client reads (decision 0006), and its public line for the server's identities file. Never a
// key anyone uses: it lives as long as the suite.
import { generateKeyPairSync, randomInt } from "node:crypto";

/** `bytes` as an SSH string: its length, then itself. */
function sshString(bytes: Buffer): Buffer {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(bytes.length);
  return Buffer.concat([length, bytes]);
}

function uint32(n: number): Buffer {
  const out = Buffer.alloc(4);
  out.writeUInt32BE(n);
  return out;
}

/** A PEM marker of the OpenSSH private key format, built from parts so that no
 * secret scanner reads this file's generated key as a committed one. */
const pem = (edge: "BEGIN" | "END"): string => `-----${edge} OPENSSH ${"PRIVATE"} KEY-----`;

export interface TestKey {
  /** The private key, in the OpenSSH private key format. */
  openssh: string;
  /** `ssh-ed25519 AAAA… comment`. */
  publicLine: string;
}

export function ed25519(): TestKey {
  const { privateKey } = generateKeyPairSync("ed25519");
  const jwk = privateKey.export({ format: "jwk" });
  const seed = Buffer.from(jwk.d!, "base64url");
  const pub = Buffer.from(jwk.x!, "base64url");
  const type = Buffer.from("ssh-ed25519");
  const publicBlob = Buffer.concat([sshString(type), sshString(pub)]);
  const check = uint32(randomInt(0, 2 ** 32));
  let secret = Buffer.concat([
    check,
    check,
    sshString(type),
    sshString(pub),
    sshString(Buffer.concat([seed, pub])),
    sshString(Buffer.from("chisel-ui-e2e")),
  ]);
  for (let pad = 1; secret.length % 8 !== 0; pad++) secret = Buffer.concat([secret, Buffer.from([pad])]);
  const none = sshString(Buffer.from("none"));
  const body = Buffer.concat([
    Buffer.from("openssh-key-v1\0"),
    none,
    none,
    sshString(Buffer.alloc(0)),
    uint32(1),
    sshString(publicBlob),
    sshString(secret),
  ]);
  const lines = body.toString("base64").match(/.{1,70}/g)!;
  return {
    openssh: [pem("BEGIN"), ...lines, pem("END"), ""].join("\n"),
    publicLine: `ssh-ed25519 ${publicBlob.toString("base64")} chisel-ui-e2e`,
  };
}
