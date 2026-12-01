/* Provider-neutral public API configuration.
 * The Pages build injects IAO_API_BASE_URL from the repository variable.
 * An absent or invalid value intentionally disables API requests.
 */
(function (global) {
  "use strict";

  function normalizeOrigin(value) {
    const raw = String(value || "").trim();
    if (!raw) return "";
    try {
      const parsed = new URL(raw);
      if (parsed.protocol !== "https:" || !parsed.hostname ||
          parsed.username || parsed.password ||
          (parsed.pathname !== "/" && parsed.pathname !== "") ||
          parsed.search || parsed.hash) {
        return "";
      }
      return parsed.origin;
    } catch (_) {
      return "";
    }
  }

  const base = normalizeOrigin(global.IAO_API_BASE_URL);
  global.IAO_API_BASE = base;
  global.iaoApiUrl = function (path) {
    if (!base) throw new Error("IAO_API_ENDPOINT_NOT_CONFIGURED");
    const rawPath = String(path || "");
    if (rawPath.startsWith("//") || /^[a-z][a-z0-9+.-]*:/i.test(rawPath) ||
        rawPath.includes("\\\\")) {
      throw new Error("IAO_API_PATH_INVALID");
    }
    const relative = rawPath.replace(/^\\/+/, "");
    const resolved = new URL(relative, base + "/");
    if (resolved.origin !== base) throw new Error("IAO_API_PATH_INVALID");
    return resolved.toString();
  };
})(window);
