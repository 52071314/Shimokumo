// wx.request 封装：基址、超时、错误统一。所有请求带 X-WAF-Client: miniprogram
const app = getApp();
function request(path, method, data, needAuth) {
  return new Promise((resolve, reject) => {
    const header = { 'Content-Type': 'application/json', 'X-WAF-Client': 'miniprogram' };
    if (needAuth && app.globalData.session) header['Authorization'] = 'Bearer ' + app.globalData.session;
    wx.request({
      url: app.globalData.apiBase + path, method: method || 'GET',
      data: data || {}, header, timeout: 10000,
      success(res) {
        if (res.statusCode === 401) { wx.redirectTo({ url: '/pages/login/login' }); return reject(new Error('unauthorized')); }
        if (res.statusCode >= 200 && res.statusCode < 300) resolve(res.data);
        else reject(new Error((res.data && res.data.error) || ('HTTP ' + res.statusCode)));
      },
      fail(err) { reject(new Error(err.errMsg || 'network')); }
    });
  });
}
module.exports = { request };
