// 登录态：账户密码与会话令牌不进 wx.setStorage；仅保存 refresh_token（7 天）
// 登录方式为固定账户 administrator + config.yaml 密码（无需注册）
const app = getApp();
function ensureLogin() {
  if (app.globalData.session) return true;
  wx.redirectTo({ url: '/pages/login/login' });
  return false;
}
function saveSession(session) { app.globalData.session = session; } // 仅内存
function saveRefreshToken(rt) { wx.setStorageSync('waf_refresh_token', rt); app.globalData.refreshToken = rt; }
function clear() { app.globalData.session = null; wx.removeStorageSync('waf_refresh_token'); }
module.exports = { ensureLogin, saveSession, saveRefreshToken, clear };
