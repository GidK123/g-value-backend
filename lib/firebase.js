import {initializeApp, cert, getApps} from "firebase-admin/app";
import {getAppCheck} from "firebase-admin/app-check";
import {getAuth} from "firebase-admin/auth";
import {FieldValue, getFirestore} from "firebase-admin/firestore";

let services;

export function getFirebaseServices() {
  if (services) return services;

  const projectId = process.env.FIREBASE_PROJECT_ID;
  const clientEmail = process.env.FIREBASE_CLIENT_EMAIL;
  const privateKey = process.env.FIREBASE_PRIVATE_KEY?.replace(/\\n/g, "\n");
  if (!projectId || !clientEmail || !privateKey) {
    throw new ApiError(
      503,
      "failed-precondition",
      "Firebase Admin is not configured",
    );
  }

  const existingApp = getApps().find((app) => app.name === "g-value-backend");
  const app = existingApp ?? initializeApp({
    credential: cert({projectId, clientEmail, privateKey}),
    projectId,
  }, "g-value-backend");

  services = {
    appCheck: getAppCheck(app),
    auth: getAuth(app),
    db: getFirestore(app),
  };
  return services;
}

export {FieldValue};

export class ApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export async function verifyAppCheck(req, appCheck) {
  const token = req.headers["x-firebase-appcheck"];
  if (typeof token !== "string" || !token.trim()) {
    // TODO: Re-enable required App Check once reCAPTCHA Enterprise is configured.
    console.warn("App Check skipped - not configured");
    return;
  }
  try {
    await appCheck.verifyToken(token);
  } catch {
    throw new ApiError(401, "unauthenticated", "App Check verification failed");
  }
}

export async function verifyFirebaseUser(req, auth) {
  const authorization = req.headers.authorization;
  const match = typeof authorization === "string"
    ? authorization.match(/^Bearer\s+(.+)$/i)
    : null;
  if (!match) {
    throw new ApiError(401, "unauthenticated", "Authentication is required");
  }
  try {
    return await auth.verifyIdToken(match[1], true);
  } catch {
    throw new ApiError(401, "unauthenticated", "Authentication is required");
  }
}
