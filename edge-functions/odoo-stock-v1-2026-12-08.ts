// odoo-stock: looks up live on-hand quantities for Informatique products
// from Odoo, grouped into the categories used by the order form.
//
// Two different stock rules apply depending on the category:
//
// - Most categories (laptop, desktop, accessoire, smartphone, tablet) use
//   the "sub-location only" rule: only stock physically located in a
//   *sub-location* of "WH/Stock Net" (e.g. "WH/Stock Net/12") counts as
//   "available" — quantities sitting directly on the "WH/Stock Net" root
//   location itself (not yet sorted into a named bin) are excluded, as are
//   quantities in any other warehouse/location entirely. On top of that,
//   an item only shows up if its summed quantity across those
//   sub-locations is at least MIN_QTY_THRESHOLD, i.e. any quantity above
//   zero (the former 5-unit minimum was removed for every category in
//   October 2026, per Manu).
//
// - display (Écrans), misc (Divers), printer (Imprimantes) and projector
//   (Projecteur) use the older, simpler rule instead: any stock in
//   "WH/Stock Net" OR any of its sub-locations counts (root included), and
//   any quantity above zero is enough to list the item. See
//   LEGACY_ROOT_INCLUDED_CATEGORIES below.
//
// For laptops and desktops, also resolves an "osGroup" (win10 / win11 /
// mac / null) from Odoo's "OS" product attribute (or the Apple brand,
// which doesn't use that attribute) so the order form can restrict the OS
// dropdown to what that machine actually supports. The Odoo API key is
// read from the ODOO_API_KEY secret and never exposed to the client.

const ODOO_URL = "https://oxfamit.odoo.com";
const ODOO_DB = "oxfam-solidarity-18-0-19172206";
const ODOO_LOGIN = "<ODOO_LOGIN>";

// The location whose stock counts as "available" for the order form (see
// per-category rules above).
const STOCK_LOCATION_PATH = "WH/Stock Net";

// Minimum summed quantity (across WH/Stock Net's sub-locations only) an
// item needs to be offered on the order form: 1 = any item in stock. This
// used to be 5 (with desktop as the only exception, since 2026-09-23); the
// minimum was dropped for all categories in October 2026. Does not apply
// to the categories in LEGACY_ROOT_INCLUDED_CATEGORIES.
const MIN_QTY_THRESHOLD = 1;

// Categories that keep the older stock rule: root location included, no
// minimum-quantity threshold. Everything else uses the newer
// sub-location-only + MIN_QTY_THRESHOLD rule.
const LEGACY_ROOT_INCLUDED_CATEGORIES = new Set(["display", "misc", "printer", "projector"]);

function minQtyFor(_categoryParam: string): number {
  return MIN_QTY_THRESHOLD;
}

const CATEGORY_MAP: Record<string, string> = {
  laptop: "All / Laptops",
  desktop: "All / Desktops",
  display: "All / Displays",
  accessoire: "All / Accessoires",
  misc: "All / Misc.",
  printer: "All / Printers",
  projector: "All / Projectors",
  smartphone: "All / Smartphones",
  tablet: "All / Tablets",
};

// Categories where we also resolve the OS group for each item.
const OS_AWARE_CATEGORIES = new Set(["laptop", "desktop"]);

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

async function odooCall(service: string, method: string, args: unknown[]) {
  const resp = await fetch(`${ODOO_URL}/jsonrpc`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      method: "call",
      params: { service, method, args },
      id: Math.floor(Math.random() * 1e9),
    }),
  });
  const json = await resp.json();
  if (json.error) {
    throw new Error(json.error.data?.message || JSON.stringify(json.error));
  }
  return json.result;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { headers: corsHeaders });
  }
  try {
    const url = new URL(req.url);
    const categoryParam = url.searchParams.get("category") || "";
    const categoryPath = CATEGORY_MAP[categoryParam];
    if (!categoryPath) {
      return new Response(
        JSON.stringify({ error: "Unknown category. Use one of: " + Object.keys(CATEGORY_MAP).join(", ") }),
        { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } },
      );
    }
    const apiKey = Deno.env.get("ODOO_API_KEY");
    if (!apiKey) throw new Error("ODOO_API_KEY is not configured");
    const uid = await odooCall("common", "authenticate", [ODOO_DB, ODOO_LOGIN, apiKey, {}]);
    if (!uid) throw new Error("Odoo authentication failed");

    // Resolve the "WH/Stock Net" location id (anchor for both rules below).
    const locations = await odooCall("object", "execute_kw", [
      ODOO_DB, uid, apiKey, "stock.location", "search_read",
      [[["complete_name", "=", STOCK_LOCATION_PATH]]],
      { fields: ["id"], limit: 1 },
    ]);
    if (!locations || !locations.length) {
      throw new Error(`Stock location "${STOCK_LOCATION_PATH}" not found in Odoo`);
    }
    const stockLocationId = locations[0].id;

    const useLegacyRule = LEGACY_ROOT_INCLUDED_CATEGORIES.has(categoryParam);
    const needsOs = OS_AWARE_CATEGORIES.has(categoryParam);
    const baseFields = needsOs ? ["name", "product_template_attribute_value_ids"] : ["name"];

    let inStockProducts: any[];

    if (useLegacyRule) {
      // Older rule (display/misc/printer/projector): qty_available,
      // computed with a 'location' context key, sums stock in that
      // location AND its descendants — so this alone covers the root plus
      // all sub-locations. Any quantity above zero is enough to list.
      const products = await odooCall("object", "execute_kw", [
        ODOO_DB, uid, apiKey, "product.product", "search_read",
        [[["categ_id.complete_name", "=", categoryPath], ["sale_ok", "=", true]]],
        { fields: [...baseFields, "qty_available"], order: "name asc", limit: 500, context: { location: stockLocationId } },
      ]);
      inStockProducts = (products || []).filter((p: any) => p.qty_available > 0);
    } else {
      // Newer rule (laptop/desktop/accessoire/smartphone/tablet): only
      // stock in sub-locations of WH/Stock Net counts, root excluded, and
      // an item needs at least minQtyFor(categoryParam) units to be
      // offered - MIN_QTY_THRESHOLD, i.e. 1: any item in stock.
      const products = await odooCall("object", "execute_kw", [
        ODOO_DB, uid, apiKey, "product.product", "search_read",
        [[["categ_id.complete_name", "=", categoryPath], ["sale_ok", "=", true]]],
        { fields: baseFields, order: "name asc", limit: 500 },
      ]);

      let qtyByProductId: Record<number, number> = {};
      if (products && products.length) {
        const productIds = products.map((p: any) => p.id);
        // Sum on-hand quantity per product across WH/Stock Net's
        // sub-locations only — "child_of" the root plus an explicit
        // exclusion of the root itself excludes stock sitting directly on
        // "WH/Stock Net" (not yet sorted into a named bin) while still
        // covering any depth of sub-location under it (e.g. "WH/Stock
        // Net/12", "WH/Stock Net/A/3", etc.).
        const quantGroups = await odooCall("object", "execute_kw", [
          ODOO_DB, uid, apiKey, "stock.quant", "read_group",
          [
            [
              ["product_id", "in", productIds],
              ["location_id", "child_of", stockLocationId],
              ["location_id", "!=", stockLocationId],
            ],
            ["quantity:sum"],
            ["product_id"],
          ],
          {},
        ]);
        qtyByProductId = Object.fromEntries(
          (quantGroups || []).map((g: any) => [g.product_id[0], g.quantity]),
        );
      }

      const minQty = minQtyFor(categoryParam);
      inStockProducts = (products || [])
        .map((p: any) => ({ ...p, qty_available: qtyByProductId[p.id] || 0 }))
        .filter((p: any) => p.qty_available >= minQty);
    }

    let osGroupByProductId: Record<number, string | null> = {};
    if (needsOs && inStockProducts.length) {
      const allAttrValIds = [
        ...new Set(inStockProducts.flatMap((p: any) => p.product_template_attribute_value_ids || [])),
      ];
      if (allAttrValIds.length) {
        const attrVals = await odooCall("object", "execute_kw", [
          ODOO_DB, uid, apiKey, "product.template.attribute.value", "read",
          [allAttrValIds, ["name", "attribute_id"]],
          {},
        ]);
        const attrById: Record<number, any> = Object.fromEntries(attrVals.map((a: any) => [a.id, a]));
        osGroupByProductId = Object.fromEntries(
          inStockProducts.map((p: any) => {
            let group: string | null = null;
            if (/apple/i.test(p.name)) {
              group = "mac";
            } else {
              const osAttr = (p.product_template_attribute_value_ids || [])
                .map((id: number) => attrById[id])
                .find((a: any) => a && a.attribute_id && a.attribute_id[1] === "OS");
              if (osAttr) {
                if (/11/.test(osAttr.name)) group = "win11";
                else if (/10/.test(osAttr.name)) group = "win10";
              }
            }
            return [p.id, group];
          }),
        );
      }
    }

    const items = inStockProducts
      .map((p: any) => {
        const item: Record<string, unknown> = { name: p.name, qty: p.qty_available };
        if (needsOs) item.osGroup = osGroupByProductId[p.id] ?? null;
        return item;
      })
      .sort((a: any, b: any) => a.name.localeCompare(b.name));

    return new Response(JSON.stringify({ items }), {
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  } catch (e) {
    return new Response(JSON.stringify({ error: String(e?.message || e) }), {
      status: 500,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }
});
