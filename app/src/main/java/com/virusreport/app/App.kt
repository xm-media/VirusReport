package com.virusreport.app

import android.app.Application
import com.virusreport.app.data.ApiKeyStore

class App : Application() {
    lateinit var keyStore: ApiKeyStore
        private set

    override fun onCreate() {
        super.onCreate()
        keyStore = ApiKeyStore.get(this)
    }
}
