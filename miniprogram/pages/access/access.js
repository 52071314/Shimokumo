const {request}=require('../../utils/api.js'); const S=require('../../utils/session.js');
Page({data:{base:'',files:[{name:'waf.js',hint:'浏览器一键接入'},{name:'waf.json',hint:'网关/边缘函数契约'},{name:'waf.php',hint:'PHP 站点入口 require'},{name:'waf.html',hint:'静态页 iframe 接入'},{name:'waf.htaccess',hint:'Apache 2.4+ 站点接入'}]},
 onLoad(){if(!S.ensureLogin())return;request('/console/meta','GET',{},true).then(d=>this.setData({base:d.api_base}));},
 copyBase(){wx.setClipboardData({data:this.data.base})},
 copy(e){const n=e.currentTarget.dataset.name;request('/integrations/'+n,'GET',{},false).then(()=>{}).catch(()=>{});
   wx.setClipboardData({data:'请在 Web 控制台查看 '+n+' 完整内容'});}});
