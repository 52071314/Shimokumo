const {request}=require('../../utils/api.js'); const S=require('../../utils/session.js');
Page({data:{s:{},msg:'',oldPw:'',newPw:'',newPw2:''},onLoad(){if(!S.ensureLogin())return;this.load();},
 load(){request('/console/settings','GET',{},true).then(d=>this.setData({s:d}));},
 onDiff(e){this.setData({'s.difficulty':e.detail.value})},onIp(e){this.setData({'s.ip_monitor_level':e.detail.value})},
 onProxy(e){this.setData({'s.proxy_monitor_level':e.detail.value})},
 onProxyDirect(e){this.setData({'s.allow_proxy_direct':e.detail.checked})},
 onVpnDirect(e){this.setData({'s.allow_vpn_direct':e.detail.checked})},
 save(){const s=this.data.s;
  request('/console/settings','PUT',{difficulty:Number(s.difficulty),ip_monitor_level:Number(s.ip_monitor_level),proxy_monitor_level:Number(s.proxy_monitor_level),allow_proxy_direct:!!s.allow_proxy_direct,allow_vpn_direct:!!s.allow_vpn_direct},true)
   .then(d=>{this.setData({s:d,msg:'已保存'});request('/console/settings','GET',{},true).then(x=>this.setData({s:x}));})
   .catch(err=>this.setData({msg:'保存失败:'+err.message}));},
 onOldPw(e){this.setData({oldPw:e.detail.value})},onNewPw(e){this.setData({newPw:e.detail.value})},onNewPw2(e){this.setData({newPw2:e.detail.value})},
 changePw(){const {oldPw,newPw,newPw2}=this.data;if(!oldPw||!newPw){this.setData({msg:'请填写当前密码和新密码'});return;}
  request('/console/auth/change-password','POST',{old_password:oldPw,new_password:newPw,confirm_password:newPw2},true)
   .then(()=>{this.setData({msg:'密码已修改并写入 config.yaml，下次登录请用新密码',oldPw:'',newPw:'',newPw2:''});})
   .catch(err=>{const M={old_password_invalid:'当前密码错误',password_too_short:'新密码至少 8 位',password_mismatch:'两次新密码不一致',password_weak:'新密码不能为占位符',write_failed:'写入 config.yaml 失败',password_not_configured:'尚未设置初始密码'};this.setData({msg:'修改失败：'+(M[err.message]||err.message)});});}
});
