import {
  FieldValue,
  getFirebaseServices,
  ApiError,
  verifyAppCheck,
  verifyFirebaseUser,
} from "../lib/firebase.js";
import {requirePost, sendApiError} from "../lib/http.js";
import {hashPassword} from "../lib/member_auth.js";

export default async function handler(req, res) {
  if (!requirePost(req, res)) return;

  try {
    const {appCheck, auth, db} = getFirebaseServices();
    await verifyAppCheck(req, appCheck);
    const user = await verifyFirebaseUser(req, auth);

    const password = String(req.body?.password ?? "");
    if (password.length < 8 || password.length > 128) {
      throw new ApiError(
        400,
        "invalid-argument",
        "Password must be at least 8 characters",
      );
    }

    const member = await db.collection("users").doc(user.uid).get();
    if (!member.exists ||
        member.data()?.role !== "customer" ||
        member.data()?.kycStatus !== "approved") {
      throw new ApiError(
        403,
        "permission-denied",
        "Member account is not approved",
      );
    }

    const passwordHash = await hashPassword(password);
    await Promise.all([
      auth.updateUser(user.uid, {password}),
      db.collection("loginCredentials").doc(user.uid).set({
        passwordHash,
        updatedAt: FieldValue.serverTimestamp(),
      }),
    ]);

    return res.status(200).json({updated: true});
  } catch (error) {
    return sendApiError(res, error);
  }
}
