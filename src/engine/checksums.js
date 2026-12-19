/**
 * Mathematical checksum & structural validators for deterministic PII/PHI/PCI detection.
 * 100% pure JavaScript — runs natively inside Atlassian Forge (Zero Data Egress).
 */

export function digitsOnly(value) {
  return String(value || '').replace(/\D/g, '');
}

/**
 * Luhn algorithm (ISO/IEC 7812-1) for payment card PANs (13-19 digits).
 */
export function isValidLuhn(raw) {
  const digits = digitsOnly(raw);
  if (digits.length < 13 || digits.length > 19) return false;
  if (/^(\d)\1+$/.test(digits)) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = Number(digits[i]);
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * US ABA Routing Transit Number (9 digits, weighted mod-10 checksum).
 */
export function isValidAbaRouting(raw) {
  const d = digitsOnly(raw);
  if (d.length !== 9) return false;
  const prefix = Number(d.slice(0, 2));
  const validPrefix =
    (prefix >= 0 && prefix <= 12) ||
    (prefix >= 21 && prefix <= 32) ||
    (prefix >= 61 && prefix <= 72) ||
    prefix === 80;
  if (!validPrefix) return false;
  const nums = d.split('').map(Number);
  const sum =
    3 * (nums[0] + nums[3] + nums[6]) +
    7 * (nums[1] + nums[4] + nums[7]) +
    (nums[2] + nums[5] + nums[8]);
  return sum % 10 === 0;
}

/**
 * ISO 7064 MOD 97-10 IBAN validation.
 */
const IBAN_LENGTHS = {
  AT: 20, BE: 16, BG: 22, CH: 21, CY: 28, CZ: 24, DE: 22, DK: 18,
  EE: 20, ES: 24, FI: 18, FR: 27, GB: 22, GR: 27, HR: 21, HU: 28,
  IE: 22, IT: 27, LT: 20, LU: 20, LV: 21, MT: 31, NL: 18, NO: 15,
  PL: 28, PT: 25, RO: 24, SE: 24, SI: 19, SK: 24,
};

export function isValidIban(raw) {
  const clean = String(raw || '').replace(/[\s-]/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
  const cc = clean.slice(0, 2);
  if (IBAN_LENGTHS[cc] && clean.length !== IBAN_LENGTHS[cc]) return false;

  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const ch = rearranged.charCodeAt(i);
    if (ch >= 48 && ch <= 57) {
      remainder = (remainder * 10 + (ch - 48)) % 97;
    } else if (ch >= 65 && ch <= 90) {
      const val = ch - 55; // A=10 .. Z=35
      remainder = (remainder * 100 + val) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

/**
 * US SSN validation per SSA area/group/serial rules (rejects impossible ranges).
 */
export function isValidUsSsn(raw) {
  const d = digitsOnly(raw);
  if (d.length !== 9) return false;
  const area = Number(d.slice(0, 3));
  const group = Number(d.slice(3, 5));
  const serial = Number(d.slice(5, 9));
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  return true;
}

/**
 * UK NHS Number (10 digits, Modulus 11 checksum).
 */
export function isValidUkNhs(raw) {
  const d = digitsOnly(raw);
  if (d.length !== 10) return false;
  let sum = 0;
  for (let i = 0; i < 9; i += 1) {
    sum += Number(d[i]) * (10 - i);
  }
  const rem = 11 - (sum % 11);
  const check = rem === 11 ? 0 : rem;
  if (check === 10) return false;
  return check === Number(d[9]);
}

/**
 * US Healthcare Provider NPI (10 digits, Luhn with constant prefix 80840).
 */
export function isValidUsNpi(raw) {
  const d = digitsOnly(raw);
  if (d.length !== 10 || (d[0] !== '1' && d[0] !== '2')) return false;
  return isValidLuhn(`80840${d}`);
}

/**
 * German Tax Identification Number (Steuer-ID, 11 digits, ISO 7064 MOD 11,10).
 */
export function isValidDeSteuerId(raw) {
  const d = digitsOnly(raw);
  if (d.length !== 11 || d[0] === '0') return false;
  let product = 10;
  for (let i = 0; i < 10; i += 1) {
    let sum = (Number(d[i]) + product) % 10;
    if (sum === 0) sum = 10;
    product = (2 * sum) % 11;
  }
  let check = 11 - product;
  if (check === 10) check = 0;
  return check === Number(d[10]);
}

/**
 * French INSEE / NIR (15 chars including optional Corsica 2A/2B, key = 97 - (num % 97)).
 */
export function isValidFrNir(raw) {
  const clean = String(raw || '').replace(/[\s-]/g, '').toUpperCase();
  if (!/^[12]\d{2}(0[1-9]|1[0-2]|20)(\d{2}|2[AB])\d{8}$/.test(clean)) return false;
  const body = clean.slice(0, 13).replace('2A', '19').replace('2B', '18');
  const key = Number(clean.slice(13, 15));
  const num = BigInt(body);
  const expected = Number(97n - (num % 97n));
  return expected === key;
}

/**
 * Spanish DNI / NIE (MOD 23 letter lookup).
 */
const ES_DNI_LETTERS = 'TRWAGMYFPDXBNJZSQVHLCKE';
export function isValidEsDniNie(raw) {
  const clean = String(raw || '').replace(/[\s-]/g, '').toUpperCase();
  if (!/^[XYZ\d]\d{7}[A-Z]$/.test(clean)) return false;
  let numStr = clean.slice(0, 8);
  if (numStr[0] === 'X') numStr = `0${numStr.slice(1)}`;
  else if (numStr[0] === 'Y') numStr = `1${numStr.slice(1)}`;
  else if (numStr[0] === 'Z') numStr = `2${numStr.slice(1)}`;
  const idx = Number(numStr) % 23;
  return ES_DNI_LETTERS[idx] === clean[8];
}

/**
 * Dutch BSN (9 digits, 11-proof).
 */
export function isValidNlBsn(raw) {
  const d = digitsOnly(raw);
  if (d.length !== 9) return false;
  let sum = 0;
  for (let i = 0; i < 8; i += 1) {
    sum += Number(d[i]) * (9 - i);
  }
  sum -= Number(d[8]);
  return sum > 0 && sum % 11 === 0;
}

/**
 * Portuguese NIF (9 digits, MOD 11).
 */
export function isValidPtNif(raw) {
  const d = digitsOnly(raw);
  if (d.length !== 9) return false;
  if (!['1', '2', '3', '5', '6', '8', '9'].includes(d[0])) return false;
  let sum = 0;
  for (let i = 0; i < 8; i += 1) {
    sum += Number(d[i]) * (9 - i);
  }
  const rem = sum % 11;
  const check = rem < 2 ? 0 : 11 - rem;
  return check === Number(d[8]);
}

/**
 * 17-character Vehicle Identification Number (VIN) ISO 3779 check digit (HIPAA Safe Harbor #12).
 */
const VIN_MAP = {
  A: 1, B: 2, C: 3, D: 4, E: 5, F: 6, G: 7, H: 8,
  J: 1, K: 2, L: 3, M: 4, N: 5, P: 7, R: 9,
  S: 2, T: 3, U: 4, V: 5, W: 6, X: 7, Y: 8, Z: 9,
};
const VIN_WEIGHTS = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2];

export function isValidVin(raw) {
  const clean = String(raw || '').toUpperCase();
  if (!/^[A-HJ-NPR-Z0-9]{17}$/.test(clean)) return false;
  let sum = 0;
  for (let i = 0; i < 17; i += 1) {
    const ch = clean[i];
    const val = /\d/.test(ch) ? Number(ch) : VIN_MAP[ch];
    if (val === undefined) return false;
    sum += val * VIN_WEIGHTS[i];
  }
  const rem = sum % 11;
  const expected = rem === 10 ? 'X' : String(rem);
  return clean[8] === expected;
}

/**
 * Shannon entropy (bits/char) for catching high-entropy secrets.
 */
export function shannonEntropy(value) {
  const s = String(value || '');
  if (!s.length) return 0;
  const counts = new Map();
  for (const ch of s) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / s.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}
