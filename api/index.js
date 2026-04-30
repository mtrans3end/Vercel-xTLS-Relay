export const config = { runtime: "edge" };

const TARGET_BASE = (process.env.TARGET_DOMAIN || "").replace(/\/$/, "");

// Expanded headers to strip for security/forwarding
const STRIP_HEADERS = new Set([
  "host",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "forwarded",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-forwarded-port",
  "x-real-ip", // Will be handled separately
  "cf-connecting-ip",
  "cf-ray",
  "cf-visitor",
]);

// Safe headers that should always be forwarded
const SAFE_FORWARD_HEADERS = new Set([
  "accept",
  "accept-encoding",
  "accept-language",
  "authorization",
  "cache-control",
  "content-type",
  "cookie",
  "origin",
  "referer",
  "user-agent",
]);

export default async function handler(req) {
  // Validate configuration
  if (!TARGET_BASE) {
    console.error("TARGET_DOMAIN environment variable not set");
    return new Response("Service misconfigured", { status: 500 });
  }

  // Validate target URL format
  try {
    new URL(TARGET_BASE);
  } catch (e) {
    console.error("Invalid TARGET_DOMAIN format:", TARGET_BASE);
    return new Response("Service configuration error", { status: 500 });
  }

  try {
    // Parse the request URL properly
    const url = new URL(req.url);
    const targetUrl = TARGET_BASE + url.pathname + url.search;

    // Build headers for upstream request
    const upstreamHeaders = new Headers();
    
    // Extract client IP from various headers (Vercel provides multiple)
    let clientIp = null;
    
    // Priority order for IP detection
    const ipSources = [
      req.headers.get("x-real-ip"),
      req.headers.get("x-forwarded-for"),
      req.headers.get("cf-connecting-ip"),
      req.headers.get("true-client-ip"),
    ];
    
    for (const ip of ipSources) {
      if (ip) {
        // Handle comma-separated lists (x-forwarded-for)
        clientIp = ip.split(",")[0].trim();
        break;
      }
    }

    // Process headers
    for (const [key, value] of req.headers) {
      const lowerKey = key.toLowerCase();
      
      // Skip stripped headers
      if (STRIP_HEADERS.has(lowerKey)) continue;
      
      // Skip Vercel internal headers
      if (lowerKey.startsWith("x-vercel-")) continue;
      
      // Skip empty values
      if (!value) continue;
      
      // Add to upstream
      upstreamHeaders.set(key, value);
    }
    
    // Add client IP to forwarded headers
    if (clientIp) {
      // Don't override existing x-forwarded-for, just append
      const existingForwarded = upstreamHeaders.get("x-forwarded-for");
      if (existingForwarded) {
        upstreamHeaders.set("x-forwarded-for", `${existingForwarded}, ${clientIp}`);
      } else {
        upstreamHeaders.set("x-forwarded-for", clientIp);
      }
    }

    // Add essential security headers for compatibility
    upstreamHeaders.set("accept-encoding", "gzip, deflate, br");
    
    // Determine if request has body
    const method = req.method;
    const hasBody = !["GET", "HEAD", "OPTIONS"].includes(method);
    
    // Add timeout handling (Edge runtime has its own limits)
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 25000); // 25s timeout
    
    try {
      // Make upstream request
      const response = await fetch(targetUrl, {
        method,
        headers: upstreamHeaders,
        body: hasBody ? req.body : undefined,
        signal: controller.signal,
        redirect: "manual",
      });
      
      clearTimeout(timeoutId);
      
      // Create response headers (preserve important ones, strip sensitive)
      const responseHeaders = new Headers();
      
      // Forward relevant response headers
      const allowedResponseHeaders = [
        "content-type",
        "content-length",
        "content-encoding",
        "cache-control",
        "pragma",
        "expires",
        "etag",
        "last-modified",
        "location",
        "set-cookie",
        "x-*",
      ];
      
      for (const [key, value] of response.headers) {
        const lowerKey = key.toLowerCase();
        // Allow most headers, just skip connection-related ones
        if (!lowerKey.startsWith("connection") && 
            !lowerKey.startsWith("keep-alive") &&
            lowerKey !== "transfer-encoding") {
          responseHeaders.set(key, value);
        }
      }
      
      // Add CORS headers if needed (optional, for browser clients)
      if (process.env.ENABLE_CORS === "true") {
        responseHeaders.set("access-control-allow-origin", "*");
        responseHeaders.set("access-control-allow-methods", "GET, POST, PUT, DELETE, OPTIONS");
        responseHeaders.set("access-control-allow-headers", "*");
      }
      
      // Return response
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers: responseHeaders,
      });
      
    } catch (fetchError) {
      clearTimeout(timeoutId);
      throw fetchError; // Re-throw for outer catch
    }
    
  } catch (err) {
    // Detailed error logging
    console.error("Relay error:", {
      message: err.message,
      name: err.name,
      cause: err.cause,
    });
    
    // Different error responses based on error type
    if (err.name === "AbortError") {
      return new Response("Gateway Timeout: Upstream took too long", { 
        status: 504,
        headers: { "content-type": "text/plain" }
      });
    }
    
    if (err.code === "ECONNREFUSED" || err.code === "ENOTFOUND") {
      return new Response("Bad Gateway: Cannot reach upstream server", { 
        status: 502,
        headers: { "content-type": "text/plain" }
      });
    }
    
    return new Response("Bad Gateway: Tunnel connection failed", { 
      status: 502,
      headers: { "content-type": "text/plain" }
    });
  }
}

// Handle OPTIONS preflight requests for CORS
export async function OPTIONS(req) {
  if (process.env.ENABLE_CORS === "true") {
    return new Response(null, {
      status: 204,
      headers: {
        "access-control-allow-origin": "*",
        "access-control-allow-methods": "GET, POST, PUT, DELETE, OPTIONS",
        "access-control-allow-headers": "*",
        "access-control-max-age": "86400",
      },
    });
  }
  return new Response(null, { status: 204 });
}