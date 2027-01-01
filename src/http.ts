/** Express app: POST /verify, POST /verify-presentation, GET /credential-types, GET /health. */
import express, { type Express, type NextFunction, type Request, type Response } from "express";
import type { CredentialVerifier } from "./pipeline.js";
import { verifyPresentation } from "./presentation.js";

export function createApp(verifier: CredentialVerifier): Express {
  const app = express();
  // Credentials can carry a photo (data: URI).
  app.use(express.json({ limit: "2mb" }));

  app.get("/health", (_req, res) => {
    res.json({ status: "ok", credentialTypes: verifier.config.credentialTypes.length, trustList: { description: verifier.trustList.description, ...verifier.trustList.status() }, registries: { description: verifier.registries.description, ...verifier.registries.status() } });
  });

  app.get("/credential-types", async (_req, res) => {
    const now = new Date();
    res.json(
      await Promise.all(verifier.config.credentialTypes.map(async (t) => ({
        id: t.id,
        name: t.name,
        // Null when no registry governs the type now, or the registry list can't be used (/health says why).
        authority: (await verifier.registries.find(t, now).catch(() => null))?.authority ?? null,
        vcType: t.vcType,
        context: { url: t.context.url, sha256: t.context.sha256 },
        shape: { iri: t.shape.shapeIri, sha256: t.shape.sha256 },
        trqp: t.trqp,
      }))),
    );
  });

  app.post("/verify", async (req: Request, res: Response, next: NextFunction) => {
    try {
      const body = req.body ?? {};
      const hasJwt = typeof body.jwt === "string" && body.jwt !== "";
      const hasLd = body.credential && typeof body.credential === "object" && !Array.isArray(body.credential);
      if (hasJwt === Boolean(hasLd)) {
        res.status(400).json({
          title: "Bad Request",
          detail: 'Body must be JSON with one of: { "jwt": "<VC-JWT>" } or { "credential": { <JSON-LD credential with proof> } }, and optionally "issuanceTime": "<RFC 3339>"',
        });
        return;
      }
      if (body.issuanceTime !== undefined && typeof body.issuanceTime !== "string") {
        res.status(400).json({ title: "Bad Request", detail: "issuanceTime must be an RFC 3339 string" });
        return;
      }
      const input = hasJwt ? { jwt: body.jwt } : { credential: body.credential };
      const report = await verifier.verify({ ...input, issuanceTime: body.issuanceTime }, { failFast: req.query.failFast === "true" });
      // A failed verification is a successful request: always 200 with the report.
      res.status(200).json(report);
    } catch (e) {
      next(e);
    }
  });

  app.post("/verify-presentation", async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { presentation, challenge, domain, expectedTypes } = req.body ?? {};
      const text = (v: unknown): v is string => typeof v === "string" && v !== "";
      if (
        !presentation || typeof presentation !== "object" || Array.isArray(presentation) ||
        !text(challenge) || !text(domain) || !Array.isArray(expectedTypes) || !expectedTypes.every(text)
      ) {
        res.status(400).json({
          title: "Bad Request",
          detail: 'Body must be JSON: { "presentation": { <VerifiablePresentation> }, "challenge": "…", "domain": "…", "expectedTypes": ["<credential type id>"] }',
        });
        return;
      }
      res.status(200).json(await verifyPresentation(verifier, { presentation, challenge, domain, expectedTypes }));
    } catch (e) {
      next(e);
    }
  });

  app.use((err: any, _req: Request, res: Response, _next: NextFunction) => {
    if (err?.type === "entity.parse.failed") {
      res.status(400).json({ title: "Bad Request", detail: "Request body is not valid JSON" });
      return;
    }
    if (err?.type === "entity.too.large") {
      res.status(413).json({ title: "Payload Too Large" });
      return;
    }
    res.status(500).json({ title: "Internal Server Error", detail: String(err?.message ?? err) });
  });
  return app;
}
