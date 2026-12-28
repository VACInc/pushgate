package org.pushgate.phone

import android.Manifest
import android.accessibilityservice.AccessibilityServiceInfo
import android.app.NotificationManager
import android.content.Context
import android.graphics.Rect
import android.os.Build
import android.os.ParcelFileDescriptor
import android.service.notification.StatusBarNotification
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/** One pending request notifies once, however many copies arrive and whatever happened to the first. */
@RunWith(AndroidJUnit4::class)
class SingleNotificationInstrumentedTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val manager get() = context.getSystemService(NotificationManager::class.java)
    private val id = "androidtest-once-${System.nanoTime()}"
    // Unique text: the shade can still show an earlier test's row for a moment.
    private val line = "T requests SSH to $id"

    @Before
    fun setUp() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            shell("pm grant ${context.packageName} ${Manifest.permission.POST_NOTIFICATIONS}")
        }
        clear()
        EnrollmentStore.save(
            context,
            Enrollment(
                serverUrl = "https://pushgate.example.invalid",
                deviceId = "androidtest-phone",
                enrollmentToken = "",
                enrollApi = "/api/v1/devices/{id}/enroll",
                decisionApi = "/api/v1/auth/requests/{id}/decision"
            )
        )
    }

    @After
    fun tearDown() = clear()

    @Test
    fun copyAfterTheNotificationWasRemovedStaysSilent() {
        push()
        val tag = requireNotNull(awaitPosted()).tag
        manager.cancel(tag, 1)
        awaitGone()

        push()
        AuthNotificationDispatcher(context).showDelivered(challenge())
        Thread.sleep(700)
        assertNull("the second copy notified again", posted())
    }

    @Test
    fun copyAfterARealTapOnTheNotificationStaysSilent() {
        PhoneKeyStore.stageDeviceSigningKeyForEnrollment(context).let { PhoneKeyStore.selectStagedSigningKey(context, it.alias) }
        shell("input keyevent KEYCODE_HOME")
        push()
        assertNotNull(awaitPosted())
        shell("cmd statusbar expand-notifications")
        tap()
        awaitGone()

        push()
        Thread.sleep(700)
        assertNull("the second copy notified again", posted())
        shell("input keyevent KEYCODE_HOME")
    }

    @Test
    fun anUntouchedNotificationIsNotPostedAgain() {
        push()
        val first = requireNotNull(awaitPosted()).postTime
        push()
        Thread.sleep(700)
        assertEquals(first, posted()?.postTime)
    }

    @Test
    fun everyNewRequestStillNotifies() {
        push()
        assertNotNull(awaitPosted())
        push("$id-next")
        assertNotNull(awaitPosted("$id-next"))
    }

    @Test
    fun aFailedApprovalStillComesBack() {
        push()
        manager.cancel(requireNotNull(awaitPosted()).tag, 1)
        awaitGone()
        AuthNotificationDispatcher(context).show(challenge(), failureNote = "No connection")
        assertNotNull(awaitPosted())
    }

    @Test
    fun aRestartOrExpiryForgetsTheRequest() {
        val now = 1_000_000L
        assertTrue(postOnce(id, 1, now, boot = 1))
        assertFalse(postOnce(id, 1, now + 1, boot = 1))
        assertTrue(postOnce(id, 1, now + 2, boot = 2))
        val later = now + 2 + SettledRequestStore.RETENTION_MILLIS
        assertTrue(postOnce(id, 1, later, boot = 2))
        val hour = 60 * 60 * 1000L
        assertTrue(postOnce("$id-long", hour, now, boot = 2))
        assertFalse(postOnce("$id-long", hour, now + hour - 1, boot = 2))
    }

    @Test
    fun anAppKilledWhilePostingStillNotifiesOnTheNextCopy() {
        assertThrows(IllegalStateException::class.java) {
            NotifiedRequestStore.postOnce(context, id, 60_000) { throw IllegalStateException("killed") }
        }
        push()
        assertNotNull(awaitPosted())
    }

    private fun postOnce(request: String, lifetime: Long, now: Long, boot: Int) =
        NotifiedRequestStore.postOnce(context, request, lifetime, now, boot) { true }

    private fun push(request: String = id) = instrumentation.runOnMainSync {
        val data = """{\"type\":\"auth_request\",\"data\":{\"id\":\"$request\",\"username\":\"t\",\"system\":\"h\",\"pam_service\":\"sshd\",\"push_text\":\"$line\",\"push_title\":\"PushGate\",\"expires_at\":\"$EXPIRES\",\"require_biometric\":false}}"""
        val wire = """{"type":"auth_request","device_id":"androidtest-phone","payload":"$data"}"""
        PushGateUnifiedPushReceiver().onMessage(context, wire.toByteArray(), "pushgate")
    }

    private fun challenge() = AuthChallenge(
        id = id, username = "t", system = "h", pamService = "sshd", sourceIp = null, geolocation = null,
        requestedAt = null, expiresAt = EXPIRES, requireBiometric = false, pushText = line, pushTitle = "PushGate"
    )

    private fun posted(request: String = id): StatusBarNotification? =
        manager.activeNotifications.firstOrNull { it.tag?.endsWith(":$request") == true }

    private fun awaitPosted(request: String = id): StatusBarNotification? {
        repeat(50) { posted(request)?.let { return it }; Thread.sleep(100) }
        return null
    }

    private fun awaitGone() {
        repeat(50) { if (posted() == null) return; Thread.sleep(100) }
        throw AssertionError("notification remained")
    }

    /** A finger tap on the notification text, which Android turns into the content intent. */
    private fun tap() {
        val automation = instrumentation.uiAutomation
        automation.serviceInfo = automation.serviceInfo.apply {
            flags = flags or AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS or
                AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS
        }
        // The shade ignores a tap while it is still opening, so tap again until the row is gone.
        repeat(8) {
            Thread.sleep(1500)
            if (posted() == null) return
            automation.windows.firstNotNullOfOrNull { find(it.root, line) }
                ?.let { shell("input tap ${it.centerX()} ${it.centerY()}") }
        }
        throw AssertionError("the tap did not open the notification")
    }

    private fun find(node: AccessibilityNodeInfo?, line: String): Rect? {
        if (node == null) return null
        if (node.text?.toString() == line) return Rect().also(node::getBoundsInScreen)
        return (0 until node.childCount).firstNotNullOfOrNull { find(node.getChild(it), line) }
    }

    private fun clear() {
        manager.cancelAll()
        PendingDenialScheduler.clear(context)
        Thread.sleep(300)
    }

    private fun shell(command: String) =
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command))
            .use { String(it.readBytes()) }

    private companion object {
        const val EXPIRES = "2099-07-06T12:01:00Z"
    }
}
