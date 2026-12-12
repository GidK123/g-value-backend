import {
  createHash,
  randomBytes,
  scrypt,
  timingSafeEqual,
} from "node:crypto";

const UNVERIFIABLE_PASSWORD_HASH =
  `scrypt$${"00".repeat(16)}$${"00".repeat(64)}`;

export function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

export function normalizedPhone(value) {
  const digits = value.replace(/\D/g, "");
  if (digits.startsWith("233") && digits.length === 12) return `+${digits}`;
  if (digits.startsWith("0") && digits.length === 10) {
    return `+233${digits.slice(1)}`;
  }
  return value.startsWith("+") ? `+${digits}` : digits;
}

function derivePasswordHash(password, salt) {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, 64, (error, derivedKey) => {
      if (error) {
        reject(error);
      } else {
        resolve(derivedKey);
      }
    });
  });
}

export async function hashPassword(password) {
  const salt = randomBytes(16);
  const derivedKey = await derivePasswordHash(password, salt);
  return `scrypt$${salt.toString("hex")}$${derivedKey.toString("hex")}`;
}

export async function verifyPassword(password, encodedHash) {
  const [algorithm, saltHex, keyHex] = encodedHash.split("$");
  if (algorithm !== "scrypt" || !/^[a-f0-9]{32}$/i.test(saltHex ?? "") ||
      !/^[a-f0-9]{128}$/i.test(keyHex ?? "")) {
    return false;
  }
  const salt = Buffer.from(saltHex, "hex");
  const expected = Buffer.from(keyHex, "hex");
  const actual = await derivePasswordHash(password, salt);
  return timingSafeEqual(actual, expected);
}

export async function verifyLoginPassword(password, encodedHash) {
  const passwordMatches = await verifyPassword(
    password,
    typeof encodedHash === "string" ? encodedHash : UNVERIFIABLE_PASSWORD_HASH,
  );
  return typeof encodedHash === "string" && passwordMatches;
}

export async function findUserByIdentifier(db, identifier) {
  const normalized = identifier.trim().toUpperCase();
  const byMemberId = await db.collection("users")
    .where("memberId", "==", normalized)
    .limit(1)
    .get();
  if (!byMemberId.empty) return byMemberId.docs[0];

  const phone = normalizedPhone(normalized);
  const phoneDigits = phone.replace(/\D/g, "");
  const phoneCandidates = new Set([normalized, phone, phoneDigits]);
  if (phoneDigits.startsWith("233") && phoneDigits.length === 12) {
    phoneCandidates.add(`0${phoneDigits.slice(3)}`);
  }
  for (const candidate of phoneCandidates) {
    const result = await db.collection("users")
      .where("phone", "==", candidate)
      .limit(1)
      .get();
    if (!result.empty) return result.docs[0];
  }
  return null;
}
