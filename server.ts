import path from "node:path";
import { fileURLToPath } from "node:url";
import express, { NextFunction, Request, Response } from "express";
import { apiRouter } from "./server/routes.js";
import { ApiError } from "./server/security.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function resolvePort(): number {
  const portArgIdx = process.argv.indexOf("--port");
  if (portArgIdx !== -1 && process.argv[portArgIdx + 1]) {
    const parsed = Number(process.argv[portArgIdx + 1]);
    if (!Number.isNaN(parsed) && parsed > 0) return parsed;
  }
  const envPort = process.env.PORT;
  if (envPort && envPort !== process.env.NGINX_PORT) {
    const parsed = Number(envPort);
    if (!Number.isNaN(parsed) && parsed > 0) return parsed;
  }
  return Number(process.env.DEFAULT_APP_PORT || 3000);
}

async function startServer() {
  const app = express();
  const port = resolvePort();
  const isProd = process.env.NODE_ENV === "production";

  const maxBodyBytes = Number(process.env.MAX_BODY_BYTES || 262144);
  app.use(express.json({ limit: maxBodyBytes }));

  const allowedOrigins = (process.env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);

  app.use((req, res, next) => {
    const origin = req.headers.origin;
    if (origin && (allowedOrigins.includes(origin) || allowedOrigins.includes("*"))) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Access-Control-Allow-Credentials", "true");
      res.setHeader("Access-Control-Allow-Methods", "GET,POST,PUT,OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Authorization,Content-Type,X-Request-ID");
    }
    if (req.method === "OPTIONS") {
      res.status(204).end();
      return;
    }
    next();
  });

  app.get("/health", (_req, res) => {
    res.json({ status: "ok", service: "Ransomware Readiness Assessment Tool" });
  });

  app.use("/api/v1", apiRouter);

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof ApiError) {
      const payload: Record<string, unknown> = {
        error_code: err.errorCode,
        message: err.message,
      };
      if (err.missing) {
        payload.missing = err.missing;
      }
      res.status(err.statusCode).json(payload);
      return;
    }
    if (err && typeof err === "object" && "type" in err && (err as { type?: string }).type === "entity.too.large") {
      res.status(413).json({
        error_code: "PAYLOAD_TOO_LARGE",
        message: "Request body exceeds maximum allowed size.",
      });
      return;
    }
    if (err instanceof SyntaxError && "body" in err) {
      res.status(400).json({
        error_code: "INVALID_JSON",
        message: "Request body contains invalid JSON.",
      });
      return;
    }
    console.error("Unhandled server error:", err);
    res.status(500).json({
      error_code: "INTERNAL_ERROR",
      message: "An unexpected server error occurred.",
    });
  });

  if (isProd) {
    const distDir = path.resolve(__dirname, "frontend", "dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  } else {
    const { createServer: createViteServer } = await import("vite");
    const frontendRoot = path.resolve(__dirname, "frontend");
    const vite = await createViteServer({
      root: frontendRoot,
      configFile: path.resolve(frontendRoot, "vite.config.js"),
      plugins: [
        {
          name: "disable-vite-hmr-websocket",
          transform(code, id) {
            if (id.endsWith("vite/dist/client/client.mjs")) {
              return code.replace(
                "transport.connect(createHMRHandler(handleMessage));",
                "/* HMR WebSocket disabled */",
              );
            }
          },
        },
      ],
      server: {
        middlewareMode: true,
        allowedHosts: true,
        hmr: false,
        ws: false,
      },
      appType: "spa",
    });
    app.use(vite.middlewares);
  }

  app.listen(port, "0.0.0.0", () => {
    console.log(`Ransomware Readiness server listening on http://0.0.0.0:${port}`);
  });
}

startServer().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});
