/** Characters that hide or reorder text, so a request could look different
 *  to an approver from what it is. Mirrors `payload::reveal_hidden`. */
const HIDDEN =
  // eslint-disable-next-line no-control-regex, no-misleading-character-class
  /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u2028-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\u{E0000}-\u{E0FFF}]/gu;

export function revealHidden(text: string): string {
  return text.replace(HIDDEN, (c) => `\\u{${(c.codePointAt(0) ?? 0).toString(16).toUpperCase()}}`);
}

/** Indent JSON for reading. JavaScript rounds long numbers, so a body that
 *  has one is shown exactly as it was sent. */
export function prettyBody(text: string): string {
  if (/\d{16,}|\d[eE][+-]?\d/.test(text)) return revealHidden(text);
  try {
    return revealHidden(JSON.stringify(JSON.parse(text), null, 2));
  } catch {
    return revealHidden(text);
  }
}
