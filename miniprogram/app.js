App({
  globalData: { apiBase: '', refreshToken: null, session: null },
  onLaunch() {
    // api.base_url 与服务端 /console/meta 保持一致；如变更需同步小程序后台服务器域名白名单
    this.globalData.apiBase = 'https://waf.example.com';
    const rt = wx.getStorageSync('waf_refresh_token');
    if (rt) this.globalData.refreshToken = rt;
  }
});
