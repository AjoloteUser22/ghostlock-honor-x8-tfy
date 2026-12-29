package com.tfyroot.app.shizuku;

import com.tfyroot.app.shizuku.ITfyCallback;

interface ITfyUserService {
    void destroy() = 16777114;
    void runTfyFlow(ITfyCallback callback, boolean dryRun) = 2;
    void cancel() = 3;
}
