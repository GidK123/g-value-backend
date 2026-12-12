import {ApiError} from "./firebase.js";

export function setCorsHeaders(res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization, X-Firebase-AppCheck",
  );
  res.setHeader("Access-Control-Max-Age", "86400");
}

export function sendApiError(res, error) {
  if (error instanceof ApiError) {
    return res.status(error.status).json({
      status: false,
      code: error.code,
      message: error.message,
    });
  }

  console.error("Firebase API request failed", {
    name: error instanceof Error ? error.name : "UnknownError",
    message: error instanceof Error ? error.message : "Unknown error",
  });
  return res.status(500).json({
    status: false,
    code: "internal",
    message: "The request could not be completed",
  });
}

export function requirePost(req, res) {
  setCorsHeaders(res);
  if (req.method === "OPTIONS") {
    res.status(204).end();
    return false;
  }
  if (req.method !== "POST") {
    res.status(405).json({
      status: false,
      code: "method-not-allowed",
      message: "Method not allowed",
    });
    return false;
  }
  return true;
}
