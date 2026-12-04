/* No verified persistent IAO backend is connected.
 * Keep the public UI honest instead of calling an expired Cloudflare tunnel.
 * Configure this only after the persistent API + worker + Tor stack is live.
 */
window.IAO_API_BASE = "";
window.IAO_BACKEND_STATUS = "BLOCKED_HOST_REQUIRED";
window.iaoApiUrl = function (path) {
 if (!window.IAO_API_BASE) throw new Error("IAO_BACKEND_NOT_CONNECTED");
 return new URL(String(path).replace(/^\\/+/, ""), window.IAO_API_BASE + "/").toString();
};
