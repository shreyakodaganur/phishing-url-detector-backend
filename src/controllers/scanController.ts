import type { Request, Response } from "express";
import { z } from "zod";
import { Scan } from "../models/Scan.js";
import { detectPhishing } from "../services/urlDetector.js";

const scanInputSchema = z.object({
  url: z.string().trim().min(1).url(),
});

function serializeScan(scan: {
  _id: unknown;
  url: string;
  score: number;
  risk: string;
  reasons: string[];
  checks: unknown[];
  createdAt: Date;
}) {
  return {
    id: String(scan._id),
    url: scan.url,
    score: scan.score,
    risk: scan.risk,
    reasons: scan.reasons,
    checks: scan.checks,
    createdAt: scan.createdAt,
  };
}

export async function createScan(request: Request, response: Response): Promise<void> {
  const parsed = scanInputSchema.safeParse(request.body);

  if (!parsed.success) {
    response.status(400).json({
      error: "Provide a valid complete URL.",
      details: z.treeifyError(parsed.error),
    });
    return;
  }

  const parsedUrl = new URL(parsed.data.url);
  if (!["http:", "https:"].includes(parsedUrl.protocol)) {
    response.status(400).json({ error: "Only HTTP and HTTPS URLs are supported." });
    return;
  }

  const result = detectPhishing(parsedUrl.href);
  const savedScan = await Scan.create({
    url: parsedUrl.href,
    normalizedUrl: parsedUrl.href,
    ...result,
  });

  response.status(201).json(serializeScan(savedScan));
}

export async function listScans(_request: Request, response: Response): Promise<void> {
  const scans = await Scan.find().sort({ createdAt: -1 }).limit(20).lean();
  response.json(scans.map(serializeScan));
}
