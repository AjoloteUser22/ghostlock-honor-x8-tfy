package com.tfyroot.app.shizuku;

oneway interface ITfyCallback {
    void onLog(String line);
    void onComplete(int exitCode);
}
