package io.github.romanvht.byedpi.core

class ByeDpiProxy {
    companion object {
        init {
            System.loadLibrary("byedpi")
        }
    }

    fun startProxy(args: Array<String>): Int = jniStartProxy(args)

    fun stopProxy(): Int {
        return jniStopProxy()
    }

    fun setLocalDnsPort(port: Int) {
        jniSetLocalDnsPort(port)
    }

    fun setBlockQuic(enabled: Boolean) {
        jniSetBlockQuic(enabled)
    }

    private external fun jniStartProxy(args: Array<String>): Int
    private external fun jniStopProxy(): Int
    private external fun jniSetLocalDnsPort(port: Int)
    private external fun jniSetBlockQuic(enabled: Boolean)
}
