// odoo-stock (version 3): live stock offered to the shops on the order form.
//
// For a category of the order form (?category=laptop, desktop, ...), returns the
// Odoo products that can be ordered and how many units are available:
//
//   { "items": [ { "name": "Lenovo ThinkPad L380", "qty": 69, "osGroup": "win10" }, ... ],
//     "meta":  { ... } }
//
// "items" keeps the exact format of version 1, so the order form needs no change.
// "meta" is new and ignored by the order form: it explains what was counted.
//
// Stock rule (decided with the warehouse, December 2026)
// ------------------------------------------------------
// Physical circuit: WH/Stock Brut (raw) -> WH/Stock Net (the root itself is a
// BUFFER: machines waiting to be sorted) -> WH/Stock Net/B0..B8 (bins, ready to ship).
//
// - Serial-numbered machines (laptop, desktop, tablet, smartphone) are only offered
//   once they are sorted into a bin: WH/Stock Net/B<digits>. The buffer (root) is
//   not counted, nor "To Verify", nor any other sub-location.
// - Displays, printers, projectors and misc. are not sorted into bins: anything in
//   the root of WH/Stock Net or in a bin counts.
// - Accessories are never offered from Odoo (the order form adds "Mouse" and
//   "Keyboard" itself).
// - Allow-list, not block-list: a new bin "B9" is counted automatically, a new
//   sub-location with another name ("To Verify", "Repair", ...) is not, until it is
//   added here on purpose.
// - Available quantity = on hand - reserved. Reserved = units already assigned to a
//   transfer that is "Ready" in Odoo (e.g. a store delivery not yet validated).
// - Negative quantities (Odoo data-entry errors, e.g. a delivery taken from the wrong
//   location) are DEDUCTED: while we cannot guarantee that the machine facing a -1 is
//   physically there, we do not offer it.
// - Only products that can be sold and are not archived; products sharing the same
//   name are added together (the order form identifies a model by its name).
// - A product is offered from MIN_QTY units.
//
//
// New in version 3: orders already placed on the order form are DEDUCTED
// ---------------------------------------------------------------------
// An order is entered days before its delivery exists in Odoo: until then, Odoo does not
// reserve its machines and other shops could order them too. Version 3 deducts them, as
// long as Odoo does not take over:
//
// - LINK: the Odoo store delivery (sequence SOUT, not cancelled) whose "Source Document"
//   (origin) contains the first 8 characters of the order id (orders.id, NOT
//   client_order_id), e.g. "f56f2fc9" for f56f2fc9-226b-45a7-...
// - Linked delivery "Ready" (assigned) or done -> the order is CLOSED: nothing deducted,
//   Odoo's reservation takes over (what the delivery lacks was replaced or will not come).
// - Delivery date passed by more than EXPIRE_DAYS days -> no longer deducted.
// - A store delivery WITHOUT any order reference, to the same store, still open or done
//   after the order was created -> the order is NOT deducted: it may be its delivery, and
//   deducting it would count the same machines twice. Same for a store with no known Odoo
//   location (STORE_LOCATIONS).
// - Otherwise the order is deducted: quantity picked if the order is prepared on the
//   site, quantity ordered otherwise. Its lines are matched by product name (start of
//   article_fr, before " / ", case and spaces ignored; old names: SITE_PRODUCT_ALIASES).
// - If the orders cannot be read, the stock is returned WITHOUT deduction (as version 2)
//   and meta.siteOrders.error says so.
// Rule tried first in the warehouse dashboard (section "Stock visible par les magasins").
//
// Odoo is only READ: the client below refuses any method that is not a read. The order
// tables are only READ too (GET requests to this project's REST API).

// ---------------------------------------------------------------- settings

/** Root of the sellable stock in Odoo (its own content = the buffer). */
const STOCK_ROOT = "WH/Stock Net";

/** Name of a bin, directly under STOCK_ROOT (B0, B1, ... B12 ...). */
const BIN_NAME = /^B\d+$/;

/** Where stock is counted for a category of the order form. */
type Scope =
  | "bins" //         bins only (serial-numbered machines, sorted)
  | "rootAndBins" //  root of STOCK_ROOT + bins
  | "none"; //        never offered from Odoo

interface CategoryRule {
  odooCategory: string; // product category in Odoo (complete name)
  scope: Scope;
  withOsGroup?: boolean; // also tell which OS the model supports (win10 / win11 / mac)
}

const CATEGORY_RULES: Record<string, CategoryRule> = {
  laptop: { odooCategory: "All / Laptops", scope: "bins", withOsGroup: true },
  desktop: { odooCategory: "All / Desktops", scope: "bins", withOsGroup: true },
  tablet: { odooCategory: "All / Tablets", scope: "bins" },
  smartphone: { odooCategory: "All / Smartphones", scope: "bins" },
  display: { odooCategory: "All / Displays", scope: "rootAndBins" },
  printer: { odooCategory: "All / Printers", scope: "rootAndBins" },
  projector: { odooCategory: "All / Projectors", scope: "rootAndBins" },
  misc: { odooCategory: "All / Misc.", scope: "rootAndBins" },
  accessoire: { odooCategory: "All / Accessoires", scope: "none" },
};

/** Smallest available quantity for a product to be offered. */
const MIN_QTY = 1;

/** Answers are kept this long in memory (fewer calls to Odoo when a shop opens the form). */
const CACHE_SECONDS = 60;

/**
 * FUTURE, DISABLED: also deduct what shops have already ordered on the order form but
 * Odoo does not know yet (orders are entered days before the delivery is created in
 * Odoo). To be switched on only once every Odoo delivery carries the reference of its
 * order: without that link an order would be deducted twice (by this deduction AND by
 * the reservation of its Odoo delivery). See quantitiesOrderedNotInOdoo() below.
 */
const DEDUCT_SITE_ORDERS = true;

/** An order whose delivery date is older than this many days is no longer deducted. */
const EXPIRE_DAYS = 3;

/** Shops of the order form (orders.store_name) -> their Odoo location (destination of the store deliveries).
 *  From the warehouse dashboard (store_mapping). A shop missing here is never deducted. */
const STORE_LOCATIONS: Record<string, string> = {
  "Bookshop Kortrijk": "Stores/Kortrijk",
  "Bookshop Liège": "Stores/BS Luik",
  "Bookshop Uccle": "Stores/BS Ukkel",
  "Computer & Bookshop Mons": "Stores/Oxfam Computer Shop Mons",
  "Computershop Ixelles": "Stores/Elsene",
  "Shop Belgica": "Stores/Belgica",
  "Shop Brabançonne": "Stores/Brabançonne",
  "Shop Brugge": "Stores/Brugge",
  "Shop Charleroi rue de la Montagne": "Stores/Oxfam Shop Charleroi",
  "Shop Ciney": "Stores/Ciney",
  "Shop Dinant": "Stores/Dinant",
  "Shop Etterbeek": "Stores/Etterbeek",
  "Shop Fléron": "Stores/Fléron",
  "Shop Gent Steendam": "Stores/Gent Steendam",
  "Shop Halle Volpestraat": "Stores/Oxfam Shop Halle",
  "Shop Herstal Laixheau": "Stores/Herstal",
  "Shop Knokke-Heist": "Stores/Knokke-Heist",
  "Shop Leuven Diestsestraat": "Stores/Leuven",
  "Shop Marcinelle": "Stores/Marcinelle",
  "Shop Mechelen": "Stores/Oxfam Tweedehand Mechelen",
  "Shop Mons Textile": "Stores/Oxfam Shop Mons Textile",
  "Shop Namur Bomel": "Stores/Namen-Bomel",
  "Shop Nivelles": "Stores/Nivelles",
  "Shop Oostende": "Stores/Oostende",
  "Shop Outre-Meuse": "Stores/Outre-Meuse",
  "Shop Vilvoorde Leuvensestraat": "Stores/Oxfam Shop Vilvoorde",
  "Shop Wilrijk": "Stores/Wilrijk",
};

/** Old product names of the order form -> Odoo product name (warehouse dashboard: site_product_aliases). */
const SITE_PRODUCT_ALIASES: Record<string, string> = {
  "Fujitsu LifeBook E546 i3 Linux AZERTY FR": "Fujitsu LifeBook E546 i3",
  "Microsoft Surface Pro 7 - With Keyboard": "Microsoft Surface Pro 7 (With QWERTY keyboard + stickers)",
  "Microsoft Surface Pro lte - With keyboard": "Microsoft Surface Pro LTE (With QWERTY keyboard + stickers)",
  "Surface 7 Access Pack": "Access Pack Microsoft Surface Pro 7",
  "Surface LT Access Pack": "Access Pack Microsoft Surface Pro LTE",
};

/** Order reference in an Odoo origin: 8 hex characters standing alone (a full id is followed by "-"). */
const ORDER_REF = /(?<![0-9a-z])[0-9a-f]{8}(?![0-9a-z])/g;
const STORE_SEQUENCE = "SOUT";

// ---------------------------------------------------------------- Odoo (read only)

/** The only Odoo methods this function may call. */
const READ_METHODS = new Set(["search_read", "read", "read_group", "search_count"]);

interface OdooSettings {
  url: string;
  db: string;
  login: string;
  apiKey: string;
}

// TEMPORARY (December 2026): connection settings written in the code, as in version 1,
// until they can be stored as Supabase secrets. A secret with the same name, once set,
// takes precedence: moving to secrets later needs no code change. The API key is
// already a secret (ODOO_API_KEY) and must stay one.
const DEFAULT_SETTINGS: Record<string, string> = {
  ODOO_URL: "https://oxfamit.odoo.com",
  ODOO_DB: "oxfam-solidarity-18-0-19172206",
  // account of the existing ODOO_API_KEY (same as version 1). BEFORE DEPLOYING: either set the Supabase
  // secret ODOO_LOGIN (preferred), or replace the placeholder by the login written in the version online.
  ODOO_LOGIN: "<ODOO_LOGIN>",
};

function odooSettings(): OdooSettings {
  const get = (name: string) => {
    const value = Deno.env.get(name) || DEFAULT_SETTINGS[name];
    // "<...>" = placeholder of the copy kept outside Supabase: the real value must be set
    if (!value || /^<.*>$/.test(value)) throw new ConfigError(`secret ${name} is not set`);
    return value;
  };
  return {
    url: get("ODOO_URL").replace(/\/+$/, ""),
    db: get("ODOO_DB"),
    login: get("ODOO_LOGIN"),
    apiKey: get("ODOO_API_KEY"),
  };
}

class ConfigError extends Error {}
class OdooError extends Error {}

/** Minimal JSON-RPC client for Odoo 18 (works up to Odoo 19, where /jsonrpc is deprecated). */
class OdooReader {
  private uid: number | null = null;

  constructor(private settings: OdooSettings) {}

  private async rpc(service: string, method: string, args: unknown[]): Promise<any> {
    const response = await fetch(`${this.settings.url}/jsonrpc`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", method: "call", params: { service, method, args }, id: 1 }),
    });
    if (!response.ok) throw new OdooError(`HTTP ${response.status}`);
    const json = await response.json();
    if (json.error) throw new OdooError(json.error.data?.message || json.error.message || "Odoo error");
    return json.result;
  }

  private async login(): Promise<number> {
    if (this.uid === null) {
      const { db, login, apiKey } = this.settings;
      const uid = await this.rpc("common", "authenticate", [db, login, apiKey, {}]);
      if (!uid) throw new OdooError("authentication refused");
      this.uid = uid;
    }
    return this.uid!;
  }

  /** Calls a READ method of an Odoo model. Anything else is refused before reaching Odoo. */
  async read(model: string, method: string, args: unknown[], kwargs: Record<string, unknown> = {}): Promise<any> {
    if (!READ_METHODS.has(method)) throw new Error(`refused: ${method} is not a read method`);
    const uid = await this.login();
    const { db, apiKey } = this.settings;
    return this.rpc("object", "execute_kw", [db, uid, apiKey, model, method, args, kwargs]);
  }
}

// ---------------------------------------------------------------- stock

interface StockLocations {
  root: { id: number; name: string };
  bins: { id: number; name: string }[];
  excluded: string[]; // other sub-locations, never counted
}

/** Finds the root, its bins (and their own sub-locations, if any) and what is left out. */
async function resolveStockLocations(odoo: OdooReader): Promise<StockLocations> {
  const found: { id: number; complete_name: string }[] = await odoo.read("stock.location", "search_read", [[
    ["usage", "=", "internal"],
    "|", ["complete_name", "=", STOCK_ROOT], ["complete_name", "=like", `${STOCK_ROOT}/%`],
  ]], { fields: ["complete_name"] });
  const root = found.find((l) => l.complete_name === STOCK_ROOT);
  if (!root) throw new ConfigError(`location "${STOCK_ROOT}" not found in Odoo`);
  const bins: StockLocations["bins"] = [];
  const excluded: string[] = [];
  for (const location of found) {
    if (location.id === root.id) continue;
    const firstLevel = location.complete_name.slice(STOCK_ROOT.length + 1).split("/")[0];
    if (BIN_NAME.test(firstLevel)) bins.push({ id: location.id, name: location.complete_name });
    else excluded.push(location.complete_name);
  }
  bins.sort((a, b) => a.name.localeCompare(b.name));
  excluded.sort();
  return { root: { id: root.id, name: root.complete_name }, bins, excluded };
}

function countedLocations(scope: Scope, locations: StockLocations) {
  if (scope === "none") return [];
  return scope === "bins" ? locations.bins : [locations.root, ...locations.bins];
}

/** Available quantity per product id: sum over the counted locations of (quantity - reserved), negatives included. */
async function availableByProduct(odoo: OdooReader, odooCategory: string, locationIds: number[]): Promise<Map<number, number>> {
  const groups: { product_id: [number, string]; quantity: number; reserved_quantity: number }[] = await odoo.read(
    "stock.quant",
    "read_group",
    [
      [["location_id", "in", locationIds], ["product_id.categ_id.complete_name", "=", odooCategory]],
      ["quantity:sum", "reserved_quantity:sum"],
      ["product_id"],
    ],
    { lazy: false },
  );
  return new Map(groups.map((g) => [g.product_id[0], (g.quantity || 0) - (g.reserved_quantity || 0)]));
}

interface Product {
  id: number;
  name: string;
  sale_ok: boolean;
  active: boolean;
  product_template_attribute_value_ids?: number[];
}

/** OS family of a laptop / desktop, from Odoo's "OS" attribute (Apple products: mac). Same rule as version 1. */
async function osGroups(odoo: OdooReader, products: Product[]): Promise<Map<number, string | null>> {
  const valueIds = [...new Set(products.flatMap((p) => p.product_template_attribute_value_ids || []))];
  const values: { id: number; name: string; attribute_id: [number, string] | false }[] = valueIds.length
    ? await odoo.read("product.template.attribute.value", "read", [valueIds, ["name", "attribute_id"]])
    : [];
  const byId = new Map(values.map((v) => [v.id, v]));
  return new Map(products.map((p) => {
    if (/apple/i.test(p.name)) return [p.id, "mac"];
    const os = (p.product_template_attribute_value_ids || []).map((id) => byId.get(id))
      .find((v) => v && v.attribute_id && v.attribute_id[1] === "OS");
    if (os && /11/.test(os.name)) return [p.id, "win11"];
    if (os && /10/.test(os.name)) return [p.id, "win10"];
    return [p.id, null];
  }));
}

// ---------------------------------------------------------------- orders of the order form

/** Comparable product name: no case, no extra spaces. */
function nameKey(name: string): string {
  return String(name || "").trim().replace(/\s+/g, " ").toLowerCase();
}

const ALIASES = new Map(Object.entries(SITE_PRODUCT_ALIASES).map(([k, v]) => [nameKey(k), v]));

/** Odoo product name of an order line: article_fr before " / ", through SITE_PRODUCT_ALIASES. */
function siteProduct(article: string): string {
  const base = String(article || "").split(" / ")[0].trim();
  return (ALIASES.get(nameKey(base)) || base).trim();
}

/** Today in Brussels, "YYYY-MM-DD". */
function brusselsDate(offsetDays = 0): string {
  const d = new Date(Date.now() + offsetDays * 86400000);
  return new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Brussels" }).format(d);
}

/** "2026-12-18T09:38:38.123Z" -> "2026-12-18 09:38:38" (Odoo datetimes are UTC). */
function odooDatetime(d: Date): string {
  return d.toISOString().slice(0, 19).replace("T", " ");
}

/** Odoo datetime (UTC, "YYYY-MM-DD HH:MM:SS") -> Date. */
function fromOdoo(value: string | false | null): Date | null {
  return value ? new Date(value.replace(" ", "T") + "Z") : null;
}

/** GET on this project's REST API with the service role (set by Supabase in every function). */
async function supabaseGet(path: string): Promise<any[]> {
  const url = Deno.env.get("SUPABASE_URL");
  const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !key) throw new ConfigError("SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY not available");
  const response = await fetch(`${url.replace(/\/+$/, "")}/rest/v1/${path}`, {
    headers: { apikey: key, Authorization: `Bearer ${key}`, Accept: "application/json" },
  });
  if (!response.ok) throw new Error(`orders: HTTP ${response.status}`);
  return await response.json();
}

interface SiteOrder {
  id: string;
  store_name: string | null;
  delivery_date: string | null;
  created_at: string | null;
  picking_completed_at: string | null;
}

interface StoreDelivery {
  name: string;
  state: string;
  origin: string | false;
  location_dest_id: [number, string] | false;
  date_done: string | false;
}

type OrderStatus = "deducted" | "closed" | "expired" | "blocked" | "store_unmapped";

interface Deduction {
  units: Map<string, number>; // product name key -> quantity to deduct
  orders: Record<OrderStatus, number>;
}

/**
 * Quantities ordered on the order form that Odoo does not reserve yet, per product name key
 * (all categories at once: the caller keeps the names of its category).
 */
async function quantitiesOrderedNotInOdoo(odoo: OdooReader): Promise<Deduction> {
  const orders: SiteOrder[] = await supabaseGet(
    "orders?select=id,store_name,delivery_date,created_at,picking_completed_at&order=created_at.desc&limit=5000",
  );
  const known = new Set(orders.map((o) => String(o.id).slice(0, 8)));
  const since = brusselsDate(-EXPIRE_DAYS);
  const open = orders.filter((o) => !o.delivery_date || o.delivery_date >= since);
  const counts: Record<OrderStatus, number> = { deducted: 0, closed: 0, expired: orders.length - open.length, blocked: 0, store_unmapped: 0 };
  const units = new Map<string, number>();
  if (!open.length) return { units, orders: counts };

  // store deliveries: still open, or done since the oldest open order was created
  const oldest = open.map((o) => new Date(o.created_at || Date.now())).reduce((a, b) => (a < b ? a : b));
  const deliveries: StoreDelivery[] = await odoo.read("stock.picking", "search_read", [[
    ["picking_type_id.sequence_code", "=", STORE_SEQUENCE],
    ["state", "!=", "cancel"],
    "|", ["state", "!=", "done"], ["date_done", ">=", odooDatetime(oldest)],
  ]], { fields: ["name", "state", "origin", "location_dest_id", "date_done"] });
  const linked = new Map<string, StoreDelivery[]>();
  const unreferenced = new Map<string, StoreDelivery[]>(); // Odoo location -> deliveries
  for (const d of deliveries) {
    const refs = [...String(d.origin || "").toLowerCase().matchAll(ORDER_REF)].map((m) => m[0]).filter((r) => known.has(r));
    for (const r of refs) linked.set(r, [...(linked.get(r) || []), d]);
    if (!refs.length && d.location_dest_id) {
      const place = d.location_dest_id[1];
      unreferenced.set(place, [...(unreferenced.get(place) || []), d]);
    }
  }

  const deducted: SiteOrder[] = [];
  for (const o of open) {
    const ref = String(o.id).slice(0, 8);
    const created = o.created_at ? new Date(o.created_at) : null;
    const place = STORE_LOCATIONS[o.store_name || ""];
    if ((linked.get(ref) || []).some((d) => d.state === "assigned" || d.state === "done")) counts.closed++;
    else if (!place) counts.store_unmapped++;
    else if ((unreferenced.get(place) || []).some((d) => {
      const done = fromOdoo(d.date_done);
      return d.state !== "done" || (done !== null && created !== null && done >= created);
    })) counts.blocked++;
    else deducted.push(o);
  }
  counts.deducted = deducted.length;
  if (!deducted.length) return { units, orders: counts };

  const prepared = new Set(deducted.filter((o) => o.picking_completed_at).map((o) => o.id));
  const lines: { order_id: string; article_fr: string; quantity: number | null; quantity_picked: number | null }[] =
    await supabaseGet(`order_lines?select=order_id,article_fr,quantity,quantity_picked&order_id=in.(${deducted.map((o) => o.id).join(",")})`);
  for (const l of lines) {
    const picked = l.quantity_picked;
    const qty = prepared.has(l.order_id) && picked !== null && picked !== undefined ? Number(picked) || 0 : Number(l.quantity) || 0;
    if (qty > 0) {
      const key = nameKey(siteProduct(l.article_fr));
      units.set(key, (units.get(key) || 0) + qty);
    }
  }
  return { units, orders: counts };
}

/** Deduction shared by all categories for CACHE_SECONDS (one read of the orders for the whole form). */
let deductionCache: { at: number; value: Promise<Deduction> } | null = null;

function siteDeduction(odoo: OdooReader): Promise<Deduction> {
  if (!deductionCache || Date.now() - deductionCache.at >= CACHE_SECONDS * 1000) {
    const value = quantitiesOrderedNotInOdoo(odoo);
    deductionCache = { at: Date.now(), value };
    value.catch(() => { deductionCache = null; });
  }
  return deductionCache.value;
}

interface Item {
  name: string;
  qty: number;
  osGroup?: string | null;
}

async function stockForCategory(category: string, rule: CategoryRule) {
  const odoo = new OdooReader(odooSettings());
  const locations = await resolveStockLocations(odoo);
  const counted = countedLocations(rule.scope, locations);
  const meta = {
    generatedAt: new Date().toISOString(),
    category,
    rule: rule.scope,
    countedLocations: counted.map((l) => l.name),
    excludedLocations: rule.scope === "bins" ? [locations.root.name, ...locations.excluded] : locations.excluded,
    reservedDeducted: true,
    negativesDeducted: true,
    siteOrdersDeducted: DEDUCT_SITE_ORDERS,
    siteOrders: null as null | { error?: string; orders?: Record<OrderStatus, number>; deducted?: { name: string; qty: number }[] },
  };
  if (!counted.length) return { items: [] as Item[], meta };

  const available = await availableByProduct(odoo, rule.odooCategory, counted.map((l) => l.id));
  const ids = [...available.keys()];
  const fields = ["name", "sale_ok", "active", ...(rule.withOsGroup ? ["product_template_attribute_value_ids"] : [])];
  const products: Product[] = ids.length
    ? (await odoo.read("product.product", "read", [ids, fields], { context: { active_test: false } }))
      .filter((p: Product) => p.sale_ok && p.active)
    : [];
  const os = rule.withOsGroup ? await osGroups(odoo, products) : new Map<number, string | null>();

  // products with the same name are offered as one line
  const byName = new Map<string, Item>();
  for (const product of products) {
    const item = byName.get(product.name) ?? { name: product.name, qty: 0, ...(rule.withOsGroup ? { osGroup: null } : {}) };
    item.qty += available.get(product.id) || 0;
    if (rule.withOsGroup && !item.osGroup) item.osGroup = os.get(product.id) ?? null;
    byName.set(product.name, item);
  }
  if (DEDUCT_SITE_ORDERS) {
    try {
      const { units, orders } = await siteDeduction(odoo);
      const deducted: { name: string; qty: number }[] = [];
      for (const item of byName.values()) {
        const ordered = units.get(nameKey(item.name)) || 0;
        if (ordered) {
          item.qty -= ordered;
          deducted.push({ name: item.name, qty: ordered });
        }
      }
      meta.siteOrders = { orders, deducted };
    } catch (error) {
      // stock still offered, without the deduction (as version 2)
      console.error("odoo-stock orders", category, error);
      meta.siteOrders = { error: "orders_unavailable" };
    }
  }
  const items = [...byName.values()]
    .map((item) => ({ ...item, qty: Math.round(item.qty) }))
    .filter((item) => item.qty >= MIN_QTY)
    .sort((a, b) => a.name.localeCompare(b.name));
  return { items, meta };
}

// ---------------------------------------------------------------- HTTP

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { ...corsHeaders, "Content-Type": "application/json" } });
}

const cache = new Map<string, { at: number; body: unknown }>();

Deno.serve(async (request) => {
  if (request.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
  const category = new URL(request.url).searchParams.get("category") || "";
  const rule = CATEGORY_RULES[category];
  if (!rule) {
    return json({ error: "Unknown category. Use one of: " + Object.keys(CATEGORY_RULES).join(", ") }, 400);
  }
  const cached = cache.get(category);
  if (cached && Date.now() - cached.at < CACHE_SECONDS * 1000) return json(cached.body);
  try {
    const body = await stockForCategory(category, rule);
    cache.set(category, { at: Date.now(), body });
    return json(body);
  } catch (error) {
    // details in the function logs only; the order form shows an empty list
    console.error("odoo-stock", category, error);
    return json({ error: error instanceof ConfigError ? "configuration_error" : "odoo_unavailable" }, 500);
  }
});
