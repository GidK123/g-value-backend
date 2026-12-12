import {createHash} from "node:crypto";
import {
  FieldValue,
  getFirebaseServices,
  ApiError,
  verifyAppCheck,
  verifyFirebaseUser,
} from "../../lib/firebase.js";
import {requirePost, sendApiError} from "../../lib/http.js";

const ADMIN_ROLES = new Set(["admin", "branchOfficer", "superAdmin"]);

export default async function handler(req, res) {
  if (!requirePost(req, res)) return;

  try {
    const {appCheck, auth, db} = getFirebaseServices();
    await verifyAppCheck(req, appCheck);
    const admin = await verifyFirebaseUser(req, auth);

    const adminProfile = await db.collection("users").doc(admin.uid).get();
    if (!ADMIN_ROLES.has(adminProfile.data()?.role)) {
      throw new ApiError(403, "permission-denied", "Administrator access is required");
    }

    const requestId = String(req.body?.requestId ?? "").trim();
    const memberId = String(req.body?.memberId ?? "").trim().toUpperCase();
    const bodyAdminEmail = String(req.body?.adminEmail ?? "").trim().toLowerCase();
    const authenticatedEmail = String(admin.email ?? "").trim().toLowerCase();
    if (bodyAdminEmail && authenticatedEmail &&
        bodyAdminEmail !== authenticatedEmail) {
      throw new ApiError(403, "permission-denied", "Administrator identity mismatch");
    }
    const adminEmail = authenticatedEmail || bodyAdminEmail;

    if (!requestId) {
      throw new ApiError(400, "invalid-argument", "requestId is required");
    }
    if (!/^[A-Z0-9][A-Z0-9-]{2,63}$/.test(memberId)) {
      throw new ApiError(
        400,
        "invalid-argument",
        "Enter a valid Member ID (3-64 letters, numbers, or hyphens)",
      );
    }
    if (!adminEmail) {
      throw new ApiError(400, "invalid-argument", "adminEmail is required");
    }

    const memberRef = db.collection("users").doc(requestId);
    const accessRequestRef = db.collection("loginAccessRequests").doc(requestId);
    const mappingKey = createHash("sha256").update(memberId).digest("hex");
    const mappingRef = db.collection("memberIds").doc(mappingKey);

    await db.runTransaction(async (transaction) => {
      const memberSnapshot = await transaction.get(memberRef);
      const accessRequestSnapshot = await transaction.get(accessRequestRef);
      const mappingSnapshot = await transaction.get(mappingRef);

      if (!memberSnapshot.exists && !accessRequestSnapshot.exists) {
        throw new ApiError(404, "not-found", "Approval request not found");
      }

      if (mappingSnapshot.exists &&
          mappingSnapshot.data()?.uid !== requestId) {
        throw new ApiError(
          409,
          "already-exists",
          "That Member ID is already assigned",
        );
      }

      const currentMemberId =
        String(memberSnapshot.data()?.memberId ?? "").trim().toUpperCase();
      if (currentMemberId && currentMemberId !== memberId) {
        const currentMappingKey = createHash("sha256")
          .update(currentMemberId)
          .digest("hex");
        const currentMappingRef = db.collection("memberIds")
          .doc(currentMappingKey);
        const currentMapping = await transaction.get(currentMappingRef);
        if (currentMapping.exists &&
            currentMapping.data()?.uid === requestId) {
          transaction.delete(currentMappingRef);
        }
      }

      if (memberSnapshot.exists) {
        transaction.update(memberRef, {
          memberId,
          kycStatus: "approved",
        });
      }

      transaction.set(mappingRef, {
        uid: requestId,
        assignedAt: FieldValue.serverTimestamp(),
        assignedBy: admin.uid,
      });

      if (accessRequestSnapshot.exists) {
        transaction.update(accessRequestRef, {
          memberId,
          status: "approved",
          approvedAt: FieldValue.serverTimestamp(),
          approvedBy: adminEmail,
        });
      }
    });

    return res.status(200).json({
      success: true,
      memberId,
      requestId,
    });
  } catch (error) {
    return sendApiError(res, error);
  }
}
