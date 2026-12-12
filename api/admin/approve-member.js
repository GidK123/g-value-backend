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
    const requestEmail = String(req.body?.requestEmail ?? "").trim().toLowerCase();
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

    const accessRequestRef = db.collection("loginAccessRequests").doc(requestId);
    const mappingKey = createHash("sha256").update(memberId).digest("hex");
    const mappingRef = db.collection("memberIds").doc(mappingKey);
    let targetUid;
    let targetEmail;

    await db.runTransaction(async (transaction) => {
      const accessRequestSnapshot = await transaction.get(accessRequestRef);
      const mappingSnapshot = await transaction.get(mappingRef);

      const accessRequestData = accessRequestSnapshot.data();
      targetEmail = (
        requestEmail ||
        accessRequestData?.email ||
        accessRequestData?.requestEmail ||
        ""
      ).toLowerCase();
      if (!targetEmail) {
        throw new ApiError(
          400,
          "invalid-argument",
          "requestEmail is required",
        );
      }
      if (targetEmail === adminEmail) {
        throw new ApiError(
          400,
          "invalid-argument",
          "Cannot assign member ID to admin",
        );
      }

      if (mappingSnapshot.exists &&
          mappingSnapshot.data()?.email !== targetEmail) {
        throw new ApiError(
          409,
          "already-exists",
          "That Member ID is already assigned",
        );
      }

      const usersByEmail = await db.collection("users")
        .where("email", "==", targetEmail)
        .limit(1)
        .get();
      let targetSnapshot;
      if (!usersByEmail.empty) {
        targetSnapshot = usersByEmail.docs[0];
        targetUid = targetSnapshot.id;
      } else if (accessRequestData?.userId) {
        targetUid = String(accessRequestData.userId);
        targetSnapshot = await transaction.get(
          db.collection("users").doc(targetUid),
        );
      } else {
        targetUid = createHash("sha256").update(targetEmail).digest("hex");
        targetSnapshot = await transaction.get(
          db.collection("users").doc(targetUid),
        );
      }
      const targetRef = db.collection("users").doc(targetUid);

      const currentMemberId =
        String(targetSnapshot?.data()?.memberId ?? "").trim().toUpperCase();
      if (currentMemberId && currentMemberId !== memberId) {
        const currentMappingKey = createHash("sha256")
          .update(currentMemberId)
          .digest("hex");
        const currentMappingRef = db.collection("memberIds")
          .doc(currentMappingKey);
        const currentMapping = await transaction.get(currentMappingRef);
        if (currentMapping.exists &&
            (currentMapping.data()?.userId === targetUid ||
             currentMapping.data()?.uid === targetUid)) {
          transaction.delete(currentMappingRef);
        }
      }

      if (targetSnapshot?.exists) {
        transaction.update(targetRef, {
          memberId,
          kycStatus: "approved",
          status: "approved",
        });
      } else {
        transaction.set(targetRef, {
          email: targetEmail,
          fullName: accessRequestData?.fullName ??
            targetSnapshot?.data()?.fullName ??
            "",
          phone: accessRequestData?.phone ?? "",
          memberId,
          kycStatus: "approved",
          status: "approved",
          role: "customer",
          createdAt: FieldValue.serverTimestamp(),
        });
      }

      transaction.set(mappingRef, {
        memberId,
        userId: targetUid,
        email: targetEmail,
        assignedAt: FieldValue.serverTimestamp(),
        assignedBy: admin.uid,
      });

      if (accessRequestSnapshot.exists) {
        transaction.update(accessRequestRef, {
          memberId,
          userId: targetUid,
          email: targetEmail,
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
      targetUid,
      targetEmail,
    });
  } catch (error) {
    return sendApiError(res, error);
  }
}
