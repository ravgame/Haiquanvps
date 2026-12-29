import express from "express";
import cors from "cors";
import crypto from "crypto";

const app = express();
app.use(cors({ origin: "*" })); // Khi chạy thật, đổi thành link Web App Apps Script của bạn
app.use(express.json());

const {
  DISCORD_CLIENT_ID,
  DISCORD_CLIENT_SECRET,
  DISCORD_REDIRECT_URI,
  DISCORD_BOT_TOKEN,
  GUILD_ID,
  STAFF_ROLE_IDS = "",
  WEB_APP_URL,
} = process.env;

const memberRegistry = new Map();

app.get("/auth/discord/url", (req, res) => {
  const state = crypto.randomBytes(16).toString("hex");
  const params = new URLSearchParams({
    client_id: DISCORD_CLIENT_ID,
    response_type: "code",
    redirect_uri: DISCORD_REDIRECT_URI,
    scope: "identify guilds.members.read",
    state,
  });
  res.json({ url: `https://discord.com/oauth2/authorize?${params.toString()}`, state });
});

app.get("/auth/discord/callback", async (req, res) => {
  const { code } = req.query;
  if (!code) return res.status(400).send("Thiếu mã xác thực code.");

  const tokenRes = await fetch("https://discord.com/api/oauth2/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: DISCORD_CLIENT_ID,
      client_secret: DISCORD_CLIENT_SECRET,
      grant_type: "authorization_code",
      code,
      redirect_uri: DISCORD_REDIRECT_URI,
    }),
  });
  const tokenData = await tokenRes.json();
  if (!tokenData.access_token) return res.status(401).send("Xác thực Discord thất bại.");

  const userRes = await fetch("https://discord.com/api/users/@me", {
    headers: { Authorization: `Bearer ${tokenData.access_token}` },
  });
  const user = await userRes.json();

  let roles = [];
  let inGuild = false;
  let nick = user.global_name || user.username;

  if (GUILD_ID && DISCORD_BOT_TOKEN) {
    const memberRes = await fetch(
      `https://discord.com/api/guilds/${GUILD_ID}/members/${user.id}`,
      { headers: { Authorization: `Bot ${DISCORD_BOT_TOKEN}` } }
    );
    if (memberRes.ok) {
      const member = await memberRes.json();
      inGuild = true;
      roles = member.roles || [];
      nick = member.nick || nick;
    }
  }

  const staffIds = STAFF_ROLE_IDS.split(",").map((s) => s.trim()).filter(Boolean);
  const isStaff = roles.some((r) => staffIds.includes(r));

  const sessionToken = crypto.randomBytes(24).toString("hex");
  const profile = {
    id: user.id,
    username: user.username,
    nick,
    avatar: user.avatar
      ? `https://cdn.discordapp.com/avatars/${user.id}/${user.avatar}.png?size=128`
      : "https://cdn.discordapp.com/embed/avatars/0.png",
    inGuild,
    roles,
    roleGroup: isStaff ? "Staff / Chỉ huy" : inGuild ? "Thành viên" : "Ngoài server",
    lastLogin: new Date().toISOString(),
  };

  memberRegistry.set(sessionToken, profile);

  const target = new URL(WEB_APP_URL);
  target.searchParams.set("auth_token", sessionToken);
  res.redirect(target.toString());
});

app.get("/api/me", (req, res) => {
  const token = req.headers.authorization?.replace("Bearer ", "");
  const me = token && memberRegistry.get(token);
  if (!me) return res.status(401).json({ error: "Chưa đăng nhập" });
  res.json(me);
});

app.get("/api/members", (req, res) => {
  const token = req.headers.authorization?.replace("Bearer ", "");
  const me = token && memberRegistry.get(token);
  if (!me) return res.status(401).json({ error: "Chưa đăng nhập" });
  if (me.roleGroup !== "Staff / Chỉ huy") {
    return res.status(403).json({ error: "Chỉ Staff / Chỉ huy mới xem được danh sách" });
  }
  res.json(Array.from(memberRegistry.values()));
});

app.listen(process.env.PORT || 3000, () => console.log("Navy Auth API đang chạy"));
