/**
 * The only way this page builds markup. Children are DOM nodes or strings,
 * and a string always becomes a text node. Nothing here, or anywhere else in
 * the page, parses HTML: the Content-Security-Policy turns Trusted Types on
 * with no policy allowed, so innerHTML and its relatives throw.
 *
 * Everything pasted and everything fetched is somebody else's text. It can be
 * displayed. It cannot become structure.
 */

export type Child = Node | string | null | undefined | false;

type Attributes = Record<string, string | boolean | undefined>;

// Attributes this page sets itself. Event handlers and URL-bearing attributes
// other than href are not among them, so no data can reach one.
const ALLOWED = new Set([
  "class", "id", "for", "type", "name", "value", "role", "tabindex", "hidden", "disabled", "checked", "required", "rows",
  "placeholder", "autocomplete", "autocapitalize", "spellcheck", "inputmode", "maxlength", "open", "lang", "dir", "title",
  "href", "readonly", "selected", "scope", "datetime", "start", "novalidate",
]);

export function el<K extends keyof HTMLElementTagNameMap>(tag: K, attributes: Attributes = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) {
    if (value === undefined || value === false) continue;
    if (!ALLOWED.has(name) && !name.startsWith("aria-") && !name.startsWith("data-")) throw new Error(`attribute ${name} is not allowed`);
    if (name === "href" && typeof value === "string" && !/^(mailto:|#|https:\/\/github\.com\/ACHultman\/)/.test(value)) {
      throw new Error("only mailto:, in-page and repository links are built here");
    }
    node.setAttribute(name, value === true ? "" : value);
  }
  append(node, ...children);
  return node;
}

export function append(parent: Node, ...children: Child[]): void {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    parent.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
}

export function clear(node: Element): void {
  node.replaceChildren();
}

/** Text that is data: an address, a hostname, a header value. Monospace, wraps anywhere, never a link. */
export function data(text: string): HTMLElement {
  return el("span", { class: "data" }, text);
}

export function list(items: readonly (Child | Child[])[], ordered = false, className?: string): HTMLElement {
  return el(
    ordered ? "ol" : "ul",
    className ? { class: className } : {},
    ...items.map((item) => el("li", {}, ...(Array.isArray(item) ? item : [item]))),
  );
}

// The caller knows which element it put in the page. This is where it says so.
// eslint-disable-next-line @typescript-eslint/no-unnecessary-type-parameters
export function byId<T extends HTMLElement = HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`#${id} is missing from the page`);
  return node as T;
}
