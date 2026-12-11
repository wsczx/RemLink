import Vue from 'vue'
import DOMPurify from 'dompurify'
import App from './App.vue'
import Element from 'element-ui'
import 'element-ui/lib/theme-chalk/index.css'
import request from './plugins/request'
import router from "./plugins/router";


//TODO
Vue.config.productionTip = false
Vue.use(Element)
Vue.prototype.$sanitize = html => DOMPurify.sanitize(String(html || ''))


const vm = new Vue({
    data: {
        // 判断是否登录
        isLogin: false,
    },
    router,
    render: h => h(App),
}).$mount('#app')

request(vm)