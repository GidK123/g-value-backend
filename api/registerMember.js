import {FieldValue, getFirebaseServices, ApiError, verifyAppCheck, verifyFirebaseUser} from "../lib/firebase.js";
import {requirePost, sendApiError} from "../lib/http.js";
import {hashPassword, normalizedPhone} from "../lib/member_auth.js";

export default async function handler(req, res) {
  if (!requirePost(req, res)) return;

  try {
    const {appCheck, auth, db} = getFirebaseServices();
    await verifyAppCheck(req, appCheck);
    const decodedToken = await verifyFirebaseUser(req, auth);

    const phone = normalizedPhone(String(req.body?.phone ?? ""));
    const verifiedPhone = String(decodedToken.phone_number ?? "");
    const fullName = String(req.body?.fullName ?? "").trim();
    const dateOfBirth = String(req.body?.dateOfBirth ?? "").trim();
    const gender = String(req.body?.gender ?? "");
    const email = String(req.body?.email ?? "").trim().toLowerCase();
    const address = String(req.body?.address ?? "").trim();
    const ghanaCardNumber = String(req.body?.ghanaCardNumber ?? "")
      .trim()
      .toUpperCase();
    const password = String(req.body?.password ?? "");
    if (!phone || phone !== verifiedPhone ||
        !/^\+233\d{9}$/.test(phone) ||
        fullName.length < 2 || fullName.length > 120 ||
        !dateOfBirth || address.length < 3 || address.length > 300 ||
        !["Male", "Female", "Other"].includes(gender) ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
        ghanaCardNumber.length < 5 || ghanaCardNumber.length > 40 ||
        password.length < 8 || password.length > 128) {
      throw new ApiError(
        400,
        "invalid-argument",
        "Check the registration details and try again",
      );
    }

    const userRef = db.collection("users").doc(decodedToken.uid);
    const credentialsRef = db.collection("loginCredentials")
      .doc(decodedToken.uid);
    const passwordHash = await hashPassword(password);
    await db.runTransaction(async (transaction) => {
      const user = await transaction.get(userRef);
      if (user.exists) {
        throw new ApiError(
          409,
          "already-exists",
          "This member account is already registered",
        );
      }
      transaction.create(userRef, {
        fullName,
        dateOfBirth,
        gender,
        phone,
        email,
        address,
        ghanaCardNumber,
        mobileVerified: true,
        kycStatus: "pending",
        role: "customer",
        createdAt: FieldValue.serverTimestamp(),
      });
      transaction.create(credentialsRef, {
        passwordHash,
        updatedAt: FieldValue.serverTimestamp(),
      });
    });
    return res.status(200).json({registered: true});
  } catch (error) {
    return sendApiError(res, error);
  }
}
