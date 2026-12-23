/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Phase 6: at-rest protection for the small amount of data SafePhone BD
 * stores (scan-history numbers, the user's own domain lists and any
 * threat data the user imported).
 *
 * Values are encrypted with AES-256-GCM. The key lives in the Android
 * Keystore and never leaves it; a fresh random IV is generated for every
 * value, and the storage key name is bound as additional authenticated
 * data so a ciphertext cannot be moved to another slot unnoticed.
 *
 * Failure policy is honest, never silent plaintext: if the Keystore key
 * is unavailable or a value no longer decrypts (key invalidated, data
 * corrupted), the affected value is discarded, a one-time notice flag is
 * set for the UI, and the app continues with empty data instead of
 * crashing or falling back to storing plaintext.
 *
 * [AesGcmCodec] is pure JVM code and unit-tested on the host with a
 * software key. The Keystore provider itself can only run on a real
 * Android device, so that part is compile-checked and code-reviewed;
 * it is exercised in the phone test.
 */

object AesGcmCodec {
    const val PREFIX = "v1:"
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128
    private val random = SecureRandom()

    fun isEncrypted(value: String?): Boolean = value?.startsWith(PREFIX) == true

    fun encrypt(key: SecretKey, plaintext: String, aad: String): String {
        val iv = ByteArray(IV_BYTES).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
        val body = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        return PREFIX + Base64.getEncoder().encodeToString(iv + body)
    }

    /** Returns null on any failure: bad format, wrong key/AAD, tampering. */
    fun decrypt(key: SecretKey, encoded: String, aad: String): String? = try {
        if (!isEncrypted(encoded)) {
            null
        } else {
            val raw = Base64.getDecoder().decode(encoded.removePrefix(PREFIX))
            if (raw.size <= IV_BYTES) {
                null
            } else {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(
                    Cipher.DECRYPT_MODE, key,
                    GCMParameterSpec(TAG_BITS, raw.copyOfRange(0, IV_BYTES))
                )
                cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
                String(
                    cipher.doFinal(raw.copyOfRange(IV_BYTES, raw.size)),
                    Charsets.UTF_8
                )
            }
        }
    } catch (e: Exception) {
        null
    }
}

/** Android Keystore AES key. The key material never leaves the Keystore. */
object DataKey {
    private const val ALIAS = "safephone_data_key_v1"

    @Synchronized
    fun getOrCreate(): SecretKey? = try {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keyStore.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.secretKey
            ?: run {
                val generator = KeyGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore"
                )
                generator.init(
                    KeyGenParameterSpec.Builder(
                        ALIAS,
                        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                    )
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .setRandomizedEncryptionRequired(true)
                        .build()
                )
                generator.generateKey()
            }
    } catch (e: Exception) {
        null
    }

    /** Delete the key; every value encrypted with it becomes unreadable. */
    @Synchronized
    fun delete() {
        runCatching {
            val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (keyStore.containsAlias(ALIAS)) keyStore.deleteEntry(ALIAS)
        }
    }
}

/**
 * One-time flag telling the UI that stored data had to be reset because
 * it could no longer be decrypted. Stored as a plain boolean (it carries
 * no user data) in the settings preferences.
 */
object DataResetNotice {
    private const val KEY = "data_reset_notice"

    fun mark(context: Context) {
        context.applicationContext
            .getSharedPreferences("safephone_settings", Context.MODE_PRIVATE)
            .edit().putBoolean(KEY, true).apply()
    }

    fun consume(context: Context): Boolean {
        val prefs = context.applicationContext
            .getSharedPreferences("safephone_settings", Context.MODE_PRIVATE)
        val pending = prefs.getBoolean(KEY, false)
        if (pending) prefs.edit().remove(KEY).apply()
        return pending
    }
}

/**
 * Encrypted string values in one SharedPreferences file. Keys passed to
 * this class are the encrypted slot names; the same name is the GCM AAD.
 */
class SecureValueStore(context: Context, prefsName: String) {
    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(prefsName, Context.MODE_PRIVATE)

    /**
     * Load and decrypt [key]. When only a legacy plaintext value exists
     * ([legacyValue] non-null), it is migrated: encrypted, stored, and
     * [clearLegacy] removes the plaintext copy. Returns null when there
     * is no value or it had to be reset (notice flag set in that case).
     */
    fun load(
        key: String,
        legacyValue: String? = null,
        clearLegacy: () -> Unit = {}
    ): String? {
        val stored = prefs.getString(key, null)
        if (stored != null) {
            val secret = DataKey.getOrCreate()
            val plain = secret?.let { AesGcmCodec.decrypt(it, stored, key) }
            if (plain == null) {
                // Key lost/invalidated or data corrupted: discard the
                // unreadable value and tell the user, never crash.
                prefs.edit().remove(key).apply()
                DataResetNotice.mark(appContext)
                return null
            }
            return plain
        }
        if (legacyValue != null) {
            if (save(key, legacyValue)) clearLegacy()
            return legacyValue
        }
        return null
    }

    /** Encrypt and store [value]; false means nothing was written. */
    fun save(key: String, value: String): Boolean {
        val secret = DataKey.getOrCreate() ?: return false
        val encoded = runCatching { AesGcmCodec.encrypt(secret, value, key) }
            .getOrNull() ?: return false
        prefs.edit().putString(key, encoded).apply()
        return true
    }

    fun remove(key: String) {
        prefs.edit().remove(key).apply()
    }

    fun clearAll() {
        prefs.edit().clear().apply()
    }
}
