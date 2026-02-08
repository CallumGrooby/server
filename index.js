import express from "express";
import axios from "axios";
import cors from "cors";
import crypto from "crypto";
import cookieParser from "cookie-parser";
import dotenv from "dotenv";

dotenv.config();

const app = express();

app.use(
  cors({
    origin: process.env.FRONTEND_URL,
    credentials: true,
  }),
);
app.use(cookieParser());

const {
  SPOTIFY_CLIENT_ID,
  SPOTIFY_CLIENT_SECRET,
  SPOTIFY_REDIRECT_URI,
  FRONTEND_URL,
} = process.env;

/* =======================
   PKCE HELPERS
======================= */
function base64url(buffer) {
  return buffer
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function sha256(buffer) {
  return crypto.createHash("sha256").update(buffer).digest();
}

/* =======================
   LOGIN
======================= */
app.get("/auth/login", (req, res) => {
  const state = crypto.randomBytes(16).toString("hex");
  const codeVerifier = base64url(crypto.randomBytes(32));
  const codeChallenge = base64url(sha256(codeVerifier));

  res.cookie("spotify_state", state, {
    httpOnly: true,
    sameSite: "lax",
    secure: false,
  });

  res.cookie("spotify_verifier", codeVerifier, {
    httpOnly: true,
    sameSite: "lax",
    secure: false,
  });

  const params = new URLSearchParams({
    response_type: "code",
    client_id: SPOTIFY_CLIENT_ID,
    scope: "user-read-private user-read-email",
    redirect_uri: SPOTIFY_REDIRECT_URI,
    state,
    code_challenge_method: "S256",
    code_challenge: codeChallenge,
  });

  res.redirect(`https://accounts.spotify.com/authorize?${params}`);
});

/* =======================
   CALLBACK
======================= */
app.get("/auth/callback", async (req, res) => {
  const { code, state } = req.query;
  const storedState = req.cookies.spotify_state;
  const codeVerifier = req.cookies.spotify_verifier;

  if (!state || state !== storedState) {
    return res.status(403).send("State mismatch");
  }

  try {
    const tokenRes = await axios.post(
      "https://accounts.spotify.com/api/token",
      new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: SPOTIFY_REDIRECT_URI,
        client_id: SPOTIFY_CLIENT_ID,
        code_verifier: codeVerifier,
      }),
      { headers: { "Content-Type": "application/x-www-form-urlencoded" } },
    );

    const { access_token, refresh_token, expires_in } = tokenRes.data;

    res.cookie("access_token", access_token, {
      httpOnly: true,
      sameSite: "lax",
      secure: false,
      maxAge: expires_in * 1000,
    });

    res.cookie("refresh_token", refresh_token, {
      httpOnly: true,
      sameSite: "lax",
      secure: false,
    });

    res.redirect(FRONTEND_URL);
  } catch (err) {
    console.error(err.response?.data || err);
    res.status(500).send("Token exchange failed");
  }
});

/* =======================
   TOKEN REFRESH MIDDLEWARE
======================= */
async function withSpotifyToken(req, res, next) {
  let accessToken = req.cookies.access_token;

  if (accessToken) {
    req.spotifyToken = accessToken;
    return next();
  }

  const refreshToken = req.cookies.refresh_token;
  if (!refreshToken) return res.sendStatus(401);

  try {
    const response = await axios.post(
      "https://accounts.spotify.com/api/token",
      new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: refreshToken,
      }),
      {
        headers: {
          Authorization:
            "Basic " +
            Buffer.from(
              `${SPOTIFY_CLIENT_ID}:${SPOTIFY_CLIENT_SECRET}`,
            ).toString("base64"),
          "Content-Type": "application/x-www-form-urlencoded",
        },
      },
    );

    accessToken = response.data.access_token;

    res.cookie("access_token", accessToken, {
      httpOnly: true,
      sameSite: "lax",
      secure: false,
      maxAge: response.data.expires_in * 1000,
    });

    req.spotifyToken = accessToken;
    next();
  } catch {
    res.sendStatus(401);
  }
}

/* =======================
   API — USER PROFILE
======================= */
app.get("/api/me", withSpotifyToken, async (req, res) => {
  try {
    const spotifyRes = await axios.get("https://api.spotify.com/v1/me", {
      headers: {
        Authorization: `Bearer ${req.spotifyToken}`,
      },
    });

    res.json({ name: spotifyRes.data.display_name });
  } catch {
    res.sendStatus(500);
  }
});

app.listen(5000, () => console.log("API running on http://localhost:5000"));
