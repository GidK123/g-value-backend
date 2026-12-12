import {getFirebaseServices, ApiError, verifyAppCheck} from "../lib/firebase.js";
import {requirePost, sendApiError} from "../lib/http.js";
import {findUserByIdentifier, verifyLoginPassword} from "../lib/member_auth.js";
import {enforceIpRateLimit} from "../lib/rate_limit.js";

export default async function handler(req, res) {
  if (!requirePost(req, res)) return;

  try {
    const {appCheck, auth, db} = getFirebaseServices();
    await enforceIpRateLimit(db, req, "verify-member-login");
    await verifyAppCheck(req, appCheck);

    const identifier = String(req.body?.identifier ?? "").trim();
    const password = String(req.body?.password ?? "");
    if (!identifier) {
      throw new ApiError(401, "unauthenticated", "Invalid Member ID or password");
    }

    const user = await findUserByIdentifier(db, identifier);
    if (!user ||
        user.get("role") !== "customer" ||
        user.get("kycStatus") !== "approved") {
      throw new ApiError(401, "unauthenticated", "Invalid Member ID or password");
    }

    const credentials = user
      ? await db.collection("loginCredentials").doc(user.id).get()
      : null;
    if (!credentials?.exists || !credentials.get("passwordHash")) {
      const customToken = await auth.createCustomToken(user.id);
      return res.status(200).json({
        setupRequired: true,
        customToken,
      });
    }

    if (password.length < 8 || password.length > 128) {
      throw new ApiError(401, "unauthenticated", "Invalid Member ID or password");
    }
    const passwordMatches = await verifyLoginPassword(
      password,
      credentials?.get("passwordHash"),
    );
    if (!user || !credentials?.exists || !passwordMatches ||
        user.get("role") !== "customer" ||
        user.get("kycStatus") !== "approved") {
      throw new ApiError(401, "unauthenticated", "Invalid Member ID or password");
    }

    const customToken = await auth.createCustomToken(user.id);
    return res.status(200).json({customToken});
  } catch (error) {
    return sendApiError(res, error);
  }
}
