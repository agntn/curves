/**
 * How far the group walks go, in a module without imports, so the tool schemas can name the
 * limits without loading the arithmetic.
 */

/** Bitcoin's script element limit leaves room for historical DER padding. */
export const MAX_DER_BYTES = 520;

/** Largest p whose points are counted or listed one x at a time. */
export const MAX_COUNTED_PRIME = 1n << 20n;

/** Largest p for listing the points of one order, which multiplies every point. */
export const MAX_FILTERED_PRIME = 1n << 16n;

/** Largest p for the order of a point, found by baby step giant step over the Hasse interval. */
export const MAX_ORDER_PRIME = 1n << 48n;

/** Largest prime in the order of a log's base. The search takes one prime at a time. */
export const MAX_LOG_ORDER = 1n << 36n;

/** Most points a log inside an interval tabulates. The search covers that many scalars, squared. */
export const MAX_INTERVAL_TABLE = 1 << 20;

/** Most points the curve tool tabulates for such a log. The site's Worker has little memory. */
export const MAX_TOOL_INTERVAL_TABLE = 1 << 18;
