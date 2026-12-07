Component({properties:{label:String,value:Number,min:{type:Number,value:0},max:{type:Number,value:10}},
  methods:{onChange(e){this.setData({value:e.detail.value});this.triggerEvent('change',{value:e.detail.value});}}});
