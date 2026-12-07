const {request}=require('../../utils/api.js'); const S=require('../../utils/session.js');
const ERR={
  password_not_configured:'尚未设置密码，请先在 config.yaml 设置 auth.console_password',
  invalid_credentials:'账户名或密码错误',
  network:'网络错误，请确认服务已启动'
};
Page({
 data:{username:'administrator',password:'',configured:true,loading:false,msg:''},
 onLoad(){request('/console/auth/status','GET',{},false).then(d=>{
   this.setData({username:d.username||'administrator',configured:d.password_configured!==false});
 }).catch(()=>{});},
 onUser(e){this.setData({username:e.detail.value})},onPass(e){this.setData({password:e.detail.value})},
 login(){
  const {username,password}=this.data;
  if(!username||!password){this.setData({msg:'请填写账户名和密码'});return;}
  this.setData({loading:true,msg:''});
  request('/console/auth/login','POST',{username:username.trim(),password},false).then(d=>{
    S.saveSession(d.session);
    wx.login({success(r){if(r.code)request('/console/auth/wx/bind','POST',{session:d.session,code:r.code},true).catch(()=>{});}});
    wx.switchTab({url:'/pages/overview/overview'});
  }).catch(err=>this.setData({msg:'登录失败：'+(ERR[err.message]||err.message),loading:false}));
 }
});
