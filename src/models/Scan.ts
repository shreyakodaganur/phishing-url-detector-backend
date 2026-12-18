import mongoose, { Schema } from "mongoose";
import type { RiskLevel, UrlCheck } from "../types.js";

export interface ScanDocument {
  url: string;
  normalizedUrl: string;
  score: number;
  risk: RiskLevel;
  reasons: string[];
  checks: UrlCheck[];
  createdAt: Date;
}

const scanSchema = new Schema<ScanDocument>(
  {
    url: { type: String, required: true },
    normalizedUrl: { type: String, required: true },
    score: { type: Number, required: true, min: 0, max: 100 },
    risk: {
      type: String,
      required: true,
      enum: ["safe", "suspicious", "high-risk"],
    },
    reasons: { type: [String], required: true },
    checks: {
      type: [
        {
          label: { type: String, required: true },
          passed: { type: Boolean, required: true },
          detail: { type: String, required: true },
          _id: false,
        },
      ],
      required: true,
    },
  },
  {
    timestamps: { createdAt: true, updatedAt: false },
    versionKey: false,
  },
);

export const Scan = mongoose.model<ScanDocument>("Scan", scanSchema);
