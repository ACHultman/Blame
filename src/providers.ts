/**
 * Two short lists of well-known operators, used only to label results and to
 * add caveats. Contact details always come from the registries, never from here.
 */

/** Mail hosts, keyed by the registrable domain of the MX hostname. */
const MAIL_PROVIDERS: Record<string, string> = {
  "google.com": "Google Workspace / Gmail",
  "googlemail.com": "Google Workspace / Gmail",
  "outlook.com": "Microsoft 365 / Outlook",
  "icloud.com": "Apple iCloud Mail",
  "yahoodns.net": "Yahoo Mail",
  "protonmail.ch": "Proton Mail",
  "messagingengine.com": "Fastmail",
  "zoho.com": "Zoho Mail",
  "zoho.eu": "Zoho Mail",
  "pphosted.com": "Proofpoint",
  "mimecast.com": "Mimecast",
  "amazonaws.com": "Amazon SES / WorkMail",
  "mailgun.org": "Mailgun",
  "sendgrid.net": "Twilio SendGrid",
  "cloudflare.net": "Cloudflare Email Routing",
  "secureserver.net": "GoDaddy",
  "registrar-servers.com": "Namecheap",
  "privateemail.com": "Namecheap Private Email",
  "gandi.net": "Gandi",
  "ovh.net": "OVHcloud",
  "migadu.com": "Migadu",
  "mxroute.com": "MXroute",
  "yandex.net": "Yandex Mail",
  "yandex.ru": "Yandex Mail",
  "mail.ru": "Mail.ru",
};

export function mailProvider(mxRegistrableDomain: string | null | undefined): string | undefined {
  return mxRegistrableDomain ? MAIL_PROVIDERS[mxRegistrableDomain] : undefined;
}

/**
 * Networks that mostly front other people's servers. When an address belongs
 * to one of these, the registered owner is a proxy, not the origin host.
 */
const REVERSE_PROXIES: Record<number, string> = {
  13335: "Cloudflare",
  209242: "Cloudflare",
  54113: "Fastly",
  20940: "Akamai",
  16625: "Akamai",
  19551: "Imperva",
};

export function reverseProxy(asn: number | undefined): string | undefined {
  return asn === undefined ? undefined : REVERSE_PROXIES[asn];
}
