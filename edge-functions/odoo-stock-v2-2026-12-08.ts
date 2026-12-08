// odoo-stock (version 2): live stock offered to the shops on the order form.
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
// Odoo is only READ: the client below refuses any method that is not a read.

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
const DEDUCT_SITE_ORDERS = false;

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
  ODOO_LOGIN: "<ODOO_LOGIN>", // account of the existing ODOO_API_KEY (same as version 1)
};

function odooSettings(): OdooSettings {
  const get = (name: string) => {
    const value = Deno.env.get(name) || DEFAULT_SETTINGS[name];
    if (!value) throw new ConfigError(`secret ${name} is not set`);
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

/**
 * FUTURE, DISABLED (see DEDUCT_SITE_ORDERS): quantities ordered on the order form for a
 * delivery from today on, per product name, minus what is already reserved in an Odoo
 * delivery linked to the order. Will read the order tables of this Supabase project
 * (orders / order_lines; the model is the start of article_fr, before " / ").
 */
async function quantitiesOrderedNotInOdoo(_category: string): Promise<Map<string, number>> {
  return new Map();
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
    for (const [name, ordered] of await quantitiesOrderedNotInOdoo(category)) {
      const item = byName.get(name);
      if (item) item.qty -= ordered;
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
