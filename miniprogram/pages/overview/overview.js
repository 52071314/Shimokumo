const {request}=require('../../utils/api.js'); const S=require('../../utils/session.js');
Page({data:{o:{}},onLoad(){if(!S.ensureLogin())return;this.load();},onPullDownRefresh(){this.load(()=>wx.stopPullDownRefresh());},
 load(cb){request('/console/overview','GET',{},true).then(d=>{this.setData({o:d});cb&&cb();}).catch(()=>cb&&cb());}});
