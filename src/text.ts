import { hostToUnicode } from "./punycode.js";

/**
 * Text that arrives in an email header or a registry record was written by
 * someone else, possibly to deceive whoever reads it next. These helpers make
 * the tricks visible instead of trying to guess intent.
 */

type Hidden = "bidi" | "invisible" | "control";

const between = (cp: number, low: number, high: number): boolean => cp >= low && cp <= high;
const isPrintableAscii = (ch: string | undefined): boolean => ch !== undefined && ch >= "!" && ch <= "~";

/**
 * What kind of unseen character a code point is, or null for an ordinary one.
 * Written as ranges, not as one regular expression: half of these are
 * combining characters, and a character class full of those is its own trap.
 */
function hiddenKind(cp: number, previous: string | undefined, next: string | undefined): Hidden | null {
  // Bidirectional controls: they reorder the characters around them on screen.
  if (cp === 0x061c || cp === 0x200e || cp === 0x200f || between(cp, 0x202a, 0x202e) || between(cp, 0x2066, 0x2069)) return "bidi";
  // C0 and C1 controls.
  if (cp < 0x20 || between(cp, 0x7f, 0x9f)) return "control";
  // Characters with no width: they split a word a filter is looking for, invisibly.
  if (
    cp === 0x00ad ||
    cp === 0x034f ||
    cp === 0x115f ||
    cp === 0x1160 ||
    cp === 0x17b4 ||
    cp === 0x17b5 ||
    between(cp, 0x180b, 0x180f) ||
    cp === 0x200b ||
    between(cp, 0x2060, 0x2064) ||
    between(cp, 0x206a, 0x206f) ||
    cp === 0x3164 ||
    cp === 0xfeff ||
    cp === 0xffa0 ||
    between(cp, 0xe0000, 0xe0fff)
  ) {
    return "invisible";
  }
  // Joiners are ordinary inside emoji and in Persian or Hindi text. Between
  // two ASCII characters they have no business being there.
  if ((cp === 0x200c || cp === 0x200d) && isPrintableAscii(previous) && isPrintableAscii(next)) return "invisible";
  return null;
}

function scan(text: string, each: (ch: string, kind: Hidden | null) => void): void {
  const chars = Array.from(text);
  chars.forEach((ch, i) => {
    each(ch, hiddenKind(ch.codePointAt(0) ?? 0, chars[i - 1], chars[i + 1]));
  });
}

function codePointLabel(ch: string): string {
  return `[U+${(ch.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}]`;
}

export interface VisibleOptions {
  /** Longest result, in characters. The cut is announced, never silent. */
  maxLength?: number;
  /** Keep line breaks and tabs as they are. For blocks of text, not single values. */
  multiline?: boolean;
}

/**
 * The same text with nothing hidden in it: control characters, bidirectional
 * overrides and zero-width characters are replaced by their code point in
 * brackets, and an overlong value is cut with a note saying how much was cut.
 */
export function visible(text: string, options: VisibleOptions = {}): string {
  const { maxLength = 2_000, multiline = false } = options;
  const cut = text.length > maxLength ? text.slice(0, maxLength) : text;
  let shown = "";
  scan(cut, (ch, kind) => {
    shown += kind === null || (multiline && (ch === "\n" || ch === "\t")) ? ch : codePointLabel(ch);
  });
  return cut.length < text.length ? `${shown} [cut: ${text.length - cut.length} more characters]` : shown;
}

export interface HiddenCharacters {
  bidi: boolean;
  invisible: boolean;
  control: boolean;
}

export function hiddenCharacters(text: string): HiddenCharacters {
  const found: HiddenCharacters = { bidi: false, invisible: false, control: false };
  scan(text, (ch, kind) => {
    if (kind !== null && ch !== "\n" && ch !== "\t") found[kind] = true;
  });
  return found;
}

/** A sentence about what is hidden in a value, or null when nothing is. */
export function describeHidden(what: string, text: string): string | null {
  const found = hiddenCharacters(text);
  const kinds = [
    found.bidi ? "bidirectional control characters, which reorder text on screen" : null,
    found.invisible ? "zero-width characters, which are invisible" : null,
    found.control ? "control characters" : null,
  ].filter((k): k is string => k !== null);
  if (kinds.length === 0) return null;
  return `${what} contains ${kinds.join(" and ")}. They are shown here as [U+....] so the text reads in the order it was written.`;
}

const SCRIPTS: [name: string, pattern: RegExp][] = [
  ["Latin", /\p{Script=Latin}/u],
  ["Cyrillic", /\p{Script=Cyrillic}/u],
  ["Greek", /\p{Script=Greek}/u],
  ["Armenian", /\p{Script=Armenian}/u],
  ["Hebrew", /\p{Script=Hebrew}/u],
  ["Arabic", /\p{Script=Arabic}/u],
  ["Han", /\p{Script=Han}/u],
  ["Hiragana", /\p{Script=Hiragana}/u],
  ["Katakana", /\p{Script=Katakana}/u],
  ["Hangul", /\p{Script=Hangul}/u],
  ["Thai", /\p{Script=Thai}/u],
  ["Devanagari", /\p{Script=Devanagari}/u],
  ["Cherokee", /\p{Script=Cherokee}/u],
];

export function scriptsIn(text: string): string[] {
  return SCRIPTS.filter(([, pattern]) => pattern.test(text)).map(([name]) => name);
}

/**
 * Letters from other alphabets that are drawn like Latin ones. This is a short
 * list of the ones phishing actually uses, not the Unicode confusables table,
 * which is forty times the size. Missing an entry means a weaker hint, never a
 * wrong one: the non-ASCII warning does not depend on this list.
 */
const LOOKALIKES = new Map<string, string>(
  [
    // Cyrillic
    "аa еe оo рp сc хx уy іi јj ѕs ԁd һh ӏl ԛq ԝw кk мm тt",
    // Greek
    "αa οo νv ρp τt ιi κk υu εe χx γy ωw",
    // Armenian
    "աw հh ոn սu օo ցg զq",
    // Latin letters that are not the ones they look like
    "ıi ɑa ɡg ɩi ʀr ƅb ȷj",
  ]
    .join(" ")
    .split(" ")
    .map((pair): [string, string] => {
      const from = String.fromCodePoint(pair.codePointAt(0) ?? 0);
      return [from, pair.slice(from.length)];
    }),
);

/** What a name looks like to someone reading quickly: lookalike letters mapped to Latin, accents dropped. */
export function latinSkeleton(text: string): string {
  let out = "";
  for (const ch of Array.from(text.normalize("NFKD"))) {
    if (/\p{M}/u.test(ch)) continue;
    out += LOOKALIKES.get(ch) ?? ch;
  }
  return out.toLowerCase();
}

export interface HostnameReading {
  /** The name as DNS sees it: lowercase ASCII, xn-- labels where needed. */
  ascii: string;
  /** The name as a person would see it rendered. Same as ascii for plain names. */
  unicode: string;
  warnings: string[];
}

/**
 * Says what is unusual about a hostname someone else supplied. It does not
 * decide whether the name is malicious. An internationalized name is normal in
 * most of the world, so the wording stays at "compare", not "beware".
 */
export function readHostname(raw: string): HostnameReading | null {
  const trimmed = raw.trim().replace(/\.$/, "");
  if (trimmed === "" || trimmed.length > 255) return null;
  let ascii: string;
  try {
    ascii = new URL(`http://${trimmed}`).hostname.toLowerCase();
  } catch {
    return null;
  }
  if (ascii === "" || ascii.includes("[")) return null;
  const unicode = hostToUnicode(ascii);
  const warnings: string[] = [];
  if (unicode !== ascii) {
    const labels = unicode.split(".");
    const mixed = labels.find((label) => {
      const scripts = scriptsIn(label);
      return scripts.length > 1 && scripts.includes("Latin");
    });
    const skeleton = latinSkeleton(unicode);
    const reads = skeleton !== unicode && /^[\x21-\x7e]+$/.test(skeleton) ? skeleton : null;
    if (mixed) {
      warnings.push(
        `"${visible(unicode, { maxLength: 255 })}" mixes Latin letters with ${scriptsIn(mixed).filter((s) => s !== "Latin").join(" and ")} ` +
          `ones inside a single label. Real names rarely do that. Lookalike spellings do.`,
      );
    }
    warnings.push(
      `"${visible(unicode, { maxLength: 255 })}" is an internationalized name. On the wire it is ${ascii}` +
        (reads ? `, and at a glance it reads like ${reads}, which is a different name` : "") +
        `. Compare it with the name you expected, letter by letter.`,
    );
  }
  return { ascii, unicode, warnings };
}
