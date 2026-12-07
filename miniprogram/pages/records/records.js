const {request}=require('../../utils/api.js'); const S=require('../../utils/session.js');
Page({data:{rows:[],actions:['全部','PASS','CHALLENGE','BLOCK'],idx:0,cidr:'',beforeId:null},
 onLoad(){if(!S.ensureLogin())return;this.load();},onPullDownRefresh(){this.beforeId=null;this.load(()=>wx.stopPullDownRefresh());},
 onAction(e){this.setData({idx:e.detail.value})},onCidr(e){this.setData({cidr:e.detail.value})},
 load(cb){const a=this.data.idx===0?'':this.data.actions[this.data.idx];
  request('/console/records?action='+encodeURIComponent(a)+'&cidr='+encodeURIComponent(this.data.cidr),'GET',{},true)
   .then(d=>{this.setData({rows:d.rows||[]});cb&&cb();}).catch(()=>cb&&cb());},
 onReachBottom(){const last=this.data.rows[this.data.rows.length-1];if(!last)return;
  request('/console/records?before_id='+last.id,'GET',{},true).then(d=>{this.setData({rows:this.data.rows.concat(d.rows||[])});}).catch(()=>{});}});
