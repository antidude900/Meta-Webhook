const express = require("express");
const { json } = require("body-parser");
const crypto = require("crypto");
require("dotenv").config();


const app = express();
const PORT = 3001;
const APP_SECRET = process.env.APP_SECRET;
const VERIFY_TOKEN = process.env.VERIFY_TOKEN;
const TARGET_URLS = process.env.TARGET_URLS.split(",");

// Verify x-hub-signature header to ensure request is from Meta
function verifyRequestSignature(req, _, buf) {
  const signature = req.headers["x-hub-signature"];

  if (!signature) {
    throw new Error("Missing x-hub-signature")
  } else {
    const elements = signature.split("=");
    const signatureHash = elements[1];
    const expectedHash = crypto
      .createHmac("sha1", APP_SECRET)
      .update(buf)
      .digest("hex");

    if (signatureHash !== expectedHash) {
      throw new Error("Invalid x-hub-signature")
    }
  }
}


// Verify that callback came from Meta
app.use(json({ verify: verifyRequestSignature }));


// Global Error Handling
app.use((err, _, res, __) => {
  if (err.message === "Invalid x-hub-signature" || err.message === "Missing x-hub-signature") {
    return res.status(400).json({ error: "Signature verification failed" });
  }

  return res.status(500).json({ error: "Internal Server Error" });
});


// Root endpoint
app.get("/", (req, res) => {
  res.send("Webhook Server is Running...(Secure)");
});


// Handshaking endpoint for Meta Webhook
app.get("/webhook", (req, res) => {
  let mode = req.query["hub.mode"];
  let token = req.query["hub.verify_token"];
  let challenge = req.query["hub.challenge"];

  if (mode && token) {
    if (mode === "subscribe" && token === VERIFY_TOKEN) {
      console.log("WEBHOOK_VERIFIED");
      res.status(200).send(challenge);
    } else {
      res.sendStatus(403);
    }
  } else {
    res.sendStatus(400);
  }
});


// Endpoint for receiving webhook events and forwarding it to Target URLS
app.post("/webhook", (req, res) => {
  console.log("Received webhook:");
  const body = req.body;

  TARGET_URLS.forEach(async (url) => {
    try {
      await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify(body)
      });
    } catch (error) {
      console.error(`Failed to reach target ${url}: ${error.message}`);
    }
  });


  console.dir(body, { depth: null });
  res.status(200).send("EVENT_RECEIVED");
});



// Start the server
app.listen(PORT, () => {
  console.log(`Webhook is listening on port ${PORT}`);
  console.log(`Verification URL: https://sam.sambal.com.np/webhook`);
  console.log(`Verify Token: ${VERIFY_TOKEN}`);
});