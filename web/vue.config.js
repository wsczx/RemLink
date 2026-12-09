module.exports = {
    publicPath: '/ui',
    outputDir: './ui',
    productionSourceMap: false,
    configureWebpack: {
        performance: {
            maxAssetSize: 1000000,
            maxEntrypointSize: 1500000,
        },
    },
    chainWebpack: config => {
        if (process.env.NODE_ENV === 'production') {
            config.optimization.minimizer('terser').tap(args => {
                args[0].cache = false
                return args
            })
        }
    },
}
