export type RiskLevel = "safe" | "suspicious" | "high-risk";

export interface UrlCheck {
  label: string;
  passed: boolean;
  detail: string;
}

export interface DetectionResult {
  score: number;
  risk: RiskLevel;
  reasons: string[];
  checks: UrlCheck[];
}
