function setCorsHeaders(res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
}

export default async function handler(req, res) {
  setCorsHeaders(res);
  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "GET") {
    return res.status(405).json({status: false, message: "Method not allowed"});
  }

  const secretKey = process.env.PAYSTACK_SECRET_KEY;
  if (!secretKey) {
    return res.status(503).json({
      status: false,
      message: "Payment service is not configured",
    });
  }

  const reference = req.query.reference;
  if (
    typeof reference !== "string" ||
    !/^[A-Za-z0-9._-]{1,100}$/.test(reference)
  ) {
    return res.status(400).json({
      status: false,
      message: "A valid reference is required",
    });
  }

  try {
    const response = await fetch(
      `https://api.paystack.co/transaction/verify/${encodeURIComponent(reference)}`,
      {headers: {Authorization: `Bearer ${secretKey}`}},
    );
    const result = await response.json();
    return res.status(response.status).json(result);
  } catch {
    return res.status(502).json({
      status: false,
      message: "Unable to reach Paystack",
    });
  }
}
