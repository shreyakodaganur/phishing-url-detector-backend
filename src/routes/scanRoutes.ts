import { Router } from "express";
import { createScan, listScans } from "../controllers/scanController.js";

export const scanRoutes = Router();

scanRoutes.post("/", createScan);
scanRoutes.get("/", listScans);
