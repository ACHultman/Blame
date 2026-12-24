/**
 * A mailto: link the visitor opens in their own mail client. The page sends
 * nothing. Addresses come from registry records, so they are held to a strict
 * shape and percent-encoded: a record cannot smuggle in a second recipient, a
 * Bcc, or a body of its own.
 */

const SAFE_ADDRESS = /^[a-z0-9._+-]{1,64}@[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$/i;
/** Mail clients and operating systems cut long mailto links. Stay well under the shortest limit I know of. */
const MAX_LINK = 1_900;

export interface Mailto {
  /** Null when no address is safe to put in a link. */
  href: string | null;
  /** True when the body would not fit and has to be pasted by hand. */
  bodyOmitted: boolean;
  /** Addresses left out because they are not plainly an address. */
  refused: string[];
}

export function mailtoLink(to: readonly string[], subject: string, body: string): Mailto {
  const safe = to.filter((address) => SAFE_ADDRESS.test(address));
  const refused = to.filter((address) => !SAFE_ADDRESS.test(address));
  if (safe.length === 0) return { href: null, bodyOmitted: false, refused };
  const recipients = safe.map(encodeURIComponent).join(",");
  const withBody = `mailto:${recipients}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
  if (withBody.length <= MAX_LINK) return { href: withBody, bodyOmitted: false, refused };
  const note = "Paste the drafted report here. It was too long to pass in a link.";
  return {
    href: `mailto:${recipients}?subject=${encodeURIComponent(subject.slice(0, 300))}&body=${encodeURIComponent(note)}`,
    bodyOmitted: true,
    refused,
  };
}
