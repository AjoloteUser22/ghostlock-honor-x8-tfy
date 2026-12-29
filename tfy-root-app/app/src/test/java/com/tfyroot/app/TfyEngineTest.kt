package com.tfyroot.app

import java.io.File
import java.security.MessageDigest
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.Assert.*

class TfyEngineTest {
    @Test
    fun buildsReferenceProfile() {
        val template = File("src/main/assets/tfy/tfy-profile-template.bin").readBytes()
        val profile = TfyEngine.buildProfile(
            template, 0x2de0e00000uL, 0x2000000000uL, 0x55fdb000uL, 0x5f5d0000uL,
        )
        val md5 = MessageDigest.getInstance("MD5").digest(profile).joinToString("") { "%02x".format(it) }
        assertEquals("95e1b6330e9a8c7a7e9f1946722e915f", md5)
        val w1 = TfyEngine.readKernelU64(profile, "w1_target_raw")!!
        val w2 = TfyEngine.readKernelU64(profile, "w2_cred_raw")!!
        assertTrue(TfyEngine.validateProfile(profile, w1, w2))
    }

    @Test
    fun matchesHostB111CensusIfPresent() {
        val logFile = File("/tmp/opencode/x-census-b111a.log")
        assumeTrue(logFile.isFile)
        val log = logFile.readText()
        assertEquals(0x2000000000uL, TfyEngine.analyzeX(log))
        assertEquals(0x2de0e00000uL, TfyEngine.solveSlide(log))
        val census = TfyEngine.analyzeCensus(log)
        assertNotNull(census)
        assertEquals(0x2000000000uL, census!!.x)
        assertEquals(0x2de0e00000uL, census.slide)
    }
}
