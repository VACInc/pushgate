package org.pushgate.phone

import android.app.Activity
import android.os.CancellationSignal
import java.util.concurrent.CancellationException
import java.security.PrivateKey

class ApprovalFlow(
    private val client: DeviceAuthClient = DeviceAuthClient(),
    private val approvalGate: PhoneApprovalGate = PhoneApprovalGate()
) {
    fun approve(
        activity: Activity,
        enrollment: Enrollment,
        challenge: AuthChallenge,
        privateKey: PrivateKey,
        cancellation: CancellationSignal = CancellationSignal(),
        canSign: () -> Boolean = { true },
        callback: (Result<String>) -> Unit
    ) {
        fun submit(verified: Boolean) {
            if (cancellation.isCanceled || !canSign()) {
                callback(Result.failure(CancellationException("Approval stopped")))
                return
            }
            decideAfterFreshnessCheck(enrollment, challenge, privateKey, verified, callback)
        }
        if (!challenge.requireBiometric) {
            submit(false)
            return
        }
        approvalGate.requestApproval(activity, challenge, cancellation) { result ->
            result.onSuccess { submit(true) }.onFailure { callback(Result.failure(it)) }
        }
    }

    /** Background approve with no visible surface; refuses any challenge that requires the prompt. */
    fun approveWithoutPrompt(enrollment: Enrollment, challenge: AuthChallenge, privateKey: PrivateKey, callback: (Result<String>) -> Unit) {
        if (challenge.requireBiometric) {
            callback(Result.failure(SecurityException("Biometric approval requires the approval screen")))
            return
        }
        decideAfterFreshnessCheck(enrollment, challenge, privateKey, biometricVerified = false, callback = callback)
    }

    private fun decideAfterFreshnessCheck(
        enrollment: Enrollment,
        challenge: AuthChallenge,
        privateKey: PrivateKey,
        biometricVerified: Boolean,
        callback: (Result<String>) -> Unit
    ) {
        if (!challenge.isActionable()) {
            callback(Result.failure(SecurityException("Authentication request expired")))
            return
        }
        runCatching {
            client.decide(enrollment, challenge.id, Decision.Approve, privateKey, callback, biometricVerified)
        }.onFailure { callback(Result.failure(it)) }
    }

    fun deny(enrollment: Enrollment, challenge: AuthChallenge, privateKey: PrivateKey, callback: (Result<String>) -> Unit) {
        runCatching {
            client.decide(enrollment, challenge.id, Decision.Deny, privateKey, callback)
        }.onFailure { callback(Result.failure(it)) }
    }
}
