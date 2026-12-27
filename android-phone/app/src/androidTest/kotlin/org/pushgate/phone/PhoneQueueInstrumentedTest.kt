package org.pushgate.phone

import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToIndex
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import java.io.File
import java.time.Instant
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Runs the real Activity and signing path against a disposable device-local socket. */
class PhoneQueueInstrumentedTest {
    @get:Rule val compose = createEmptyComposeRule()
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private val notifications = context.getSystemService(NotificationManager::class.java)
    private val server = MockWebServer()
    private val prefix = "queue-${System.nanoTime()}-"
    private val attempted = CopyOnWriteArrayList<String>()
    private var biometricHost: String? = null
    private val sent = CopyOnWriteArrayList<String>()
    private val hold = CountDownLatch(1)
    private val now = Instant.now()
    @Volatile private var rows = listOf("alpha", "bravo", "charlie")
    @Volatile private var blockFirst = false
    @Volatile private var rejectFirst = false
    @Volatile private lateinit var socket: WebSocket

    private fun line(host: String) = if (host == "logs")
        "SSH group logs · 1h · collector, archive · Check that both log collectors receive and store new events"
    else "Alex requests SSH from laptop to $host"
    private fun row(host: String, seconds: Long = 180) = JSONObject()
        .put("id", prefix + host).put("system", host).put("username", "Alex")
        .put("pam_service", "SSH").put("push_text", line(host))
        .put("requested_at", now.minusSeconds(5)).put("expires_at", Instant.now().plusSeconds(seconds))
        .put("require_biometric", host == biometricHost)

    @Before fun setup() {
        val key = PhoneKeyStore.getOrCreateDeviceSigningKey(context, preferStrongBox = false)
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.requestUrl!!.encodedPath
                if (path.endsWith("/ws")) return MockResponse().withWebSocketUpgrade(object : WebSocketListener() {
                    override fun onOpen(webSocket: WebSocket, response: Response) {
                        socket = webSocket
                        webSocket.send("""{"type":"pending","data":[${rows.joinToString { row(it).toString() }}]}""")
                    }
                    override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                        webSocket.close(1000, null)
                    }
                })
                if (!path.endsWith("/decision")) return MockResponse().setResponseCode(404)
                val id = request.requestUrl!!.pathSegments.dropLast(1).last()
                attempted.add(id.removePrefix(prefix))
                val body = JSONObject(request.body.readUtf8())
                val action = body.getString("decision")
                val message = "$id.$action.false".toByteArray()
                if (body.getBoolean("biometric_verified") || !EcdsaP256Crypto.verify(
                        key.keyPair.public, message, Base64.getDecoder().decode(body.getString("signature"))
                    )) return MockResponse().setResponseCode(403)
                sent.add("$action ${id.removePrefix(prefix)}")
                if (sent.size == 1 && blockFirst) hold.await(15, TimeUnit.SECONDS)
                if (sent.size == 1 && rejectFirst) return MockResponse().setResponseCode(503)
                val status = if (action == "approve") "approved" else "denied"
                return MockResponse().setBody("""{"data":{"status":"$status"}}""")
            }
        }
        server.start()
        assertTrue(EnrollmentStore.save(context, Enrollment(
            "http://localhost:${server.port}", "queue-phone", "", "/enroll/{id}", "/requests/{id}/decision"
        )))
        assertNotNull(EnrollmentStore.load(context))
    }

    @After fun cleanup() {
        hold.countDown()
        notifications.cancelAll()
        EnrollmentStore.clear(context)
        server.shutdown()
    }

    private fun screen(test: (ActivityScenario<MainActivity>) -> Unit) {
        ActivityScenario.launch(MainActivity::class.java).use {
            waitFor(rows.last())
            test(it)
        }
    }

    private fun waitFor(host: String, present: Boolean = true) {
        compose.waitUntil(10_000) {
            compose.onAllNodesWithText(line(host)).fetchSemanticsNodes().isNotEmpty() == present
        }
    }

    private fun waitForEmpty() {
        compose.waitUntil(5000) { compose.onAllNodesWithTag("approve_button").fetchSemanticsNodes().isEmpty() }
    }

    private fun capture(name: String) {
        if (InstrumentationRegistry.getArguments().getString("capture") != "yes") return
        compose.waitForIdle()
        val shot = instrumentation.uiAutomation.takeScreenshot()
        File(context.filesDir, "$name.png").outputStream().use { shot.compress(Bitmap.CompressFormat.PNG, 100, it) }
        shot.recycle()
    }

    @Test fun groupReasonIsVisibleBeforeApproving() {
        rows = listOf("logs")
        screen {
            val results = mutableListOf<androidx.compose.ui.text.TextLayoutResult>()
            compose.onNodeWithTag("challenge_headline", useUnmergedTree = true)
                .performSemanticsAction(androidx.compose.ui.semantics.SemanticsActions.GetTextLayoutResult) { it(results) }
            assertFalse(results.single().hasVisualOverflow)
            assertEquals(line("logs"), results.single().layoutInput.text.text)
            capture("group")
        }
    }

    @Test fun repeatedTapsStayPutAndEachDecisionIsSigned() = screen {
        val buttons = compose.onAllNodesWithTag("approve_button")
        buttons.assertCountEquals(3)
        compose.onNodeWithText("Approve all").assertIsDisplayed()
        capture("queue")
        val target = buttons[0].fetchSemanticsNode().boundsInRoot.center
        for (host in rows.take(2)) {
            assertEquals(target, buttons[0].fetchSemanticsNode().boundsInRoot.center)
            buttons[0].assertIsEnabled().performClick()
            waitFor(host, false)
            if (host == "alpha") capture("midway")
        }
        assertEquals(target, buttons[0].fetchSemanticsNode().boundsInRoot.center)
        compose.onNodeWithTag("deny_button").performClick()
        waitForEmpty()
        assertEquals(listOf("approve alpha", "approve bravo", "deny charlie"), sent)
        assertTrue(notifications.activeNotifications.none { it.tag?.contains(prefix) == true })
    }

    @Test fun batchExcludesLaterArrivalsAndSkipsAlreadySettledRows() {
        blockFirst = true
        screen {
            compose.onNodeWithText("Approve all").performClick()
            compose.waitUntil(5000) { sent.size == 1 }
            socket.send("""{"type":"auth_request","data":${row("delta")}}""")
            socket.send("""{"type":"auth_decided","data":{"id":"${prefix}bravo","status":"denied"}}""")
            waitFor("bravo", false)
            waitFor("delta")
            hold.countDown()
            waitFor("charlie", false)
            compose.onNodeWithText(line("delta")).assertIsDisplayed()
            assertEquals(listOf("approve alpha", "approve charlie"), sent)
        }
    }

    @Test fun stopKeepsUnsentRequests() = stopBatch(background = false)
    @Test fun backgroundStopsBatchAndResumeReconciles() = stopBatch(background = true)

    private fun stopBatch(background: Boolean) {
        blockFirst = true
        screen { activity ->
            compose.onNodeWithText("Approve all").performClick()
            compose.waitUntil(5000) { sent.size == 1 }
            if (background) {
                activity.moveToState(Lifecycle.State.CREATED)
                rows = listOf("bravo")
            } else {
                compose.onNodeWithText("Stop").performClick()
            }
            hold.countDown()
            if (background) activity.moveToState(Lifecycle.State.RESUMED)
            waitFor("alpha", false)
            if (background) waitFor("charlie", false)
            compose.onAllNodesWithTag("approve_button")[0].assertIsEnabled()
            compose.onNodeWithText(line("bravo")).assertIsDisplayed()
            assertEquals(listOf("approve alpha"), sent)
        }
    }

    @Test fun failureLeavesRemainingRowsAndAllowsRetry() {
        rejectFirst = true
        screen {
            compose.onNodeWithText("Approve all").performClick()
            compose.waitUntil(5000) { sent.size == 1 }
            compose.waitUntil(5000) { compose.onAllNodesWithText("Approve all").fetchSemanticsNodes().isNotEmpty() }
            compose.onNodeWithText("Approve all").assertIsEnabled()
            compose.onAllNodesWithTag("approve_button")[0].performClick()
            waitFor("alpha", false)
            assertEquals(listOf("approve alpha", "approve alpha"), sent)
        }
    }

    @Test fun oneRequestAndNotificationActionsRemainIndividual() {
        rows = listOf("solo")
        screen {
            compose.onNodeWithText("Approve all").assertDoesNotExist()
            val notification = notifications.activeNotifications.single { it.tag?.contains(prefix) == true }.notification
            assertEquals(listOf("Deny", "Approve"), notification.actions.map { it.title.toString() })
            compose.onNodeWithTag("approve_button").performClick()
            waitForEmpty()
            assertEquals(listOf("approve solo"), sent)
        }
    }

    @Test fun scrollToLastAndExpireIndependently() {
        rows = listOf("alpha")
        screen {
            socket.send("""{"type":"auth_request","data":${row("short", 3)}}""")
            waitFor("short")
            waitFor("short", false)
            compose.onNodeWithText(line("alpha")).assertIsDisplayed()
            for (n in 1..12) socket.send("""{"type":"auth_request","data":${row("node$n")}}""")
            compose.waitUntil(8000) { notifications.activeNotifications.any { it.tag?.endsWith("node12") == true } }
            compose.onNodeWithTag("pending_list").performScrollToIndex(12)
            compose.onNodeWithText(line("node12")).assertIsDisplayed()
        }
    }

    @Test fun batchSignsEachRowExactlyOnce() = screen {
        compose.onNodeWithText("Approve all").performClick()
        waitForEmpty()
        assertEquals(rows.map { "approve $it" }, sent)
    }

    @Test fun competingClaimStopsBeforeSigningTheClaimedRow() = screen {
        val binding = AuthNotificationDispatcher.currentBinding(context)!!
        val claimed = AuthChallenge.fromJson(row("bravo"))
        assertTrue(DecisionClaimStore.tryClaim(context, claimed, binding, Decision.Deny))
        try {
            compose.onNodeWithText("Approve all").performClick()
            waitFor("alpha", false)
            compose.onNodeWithText("Approve all").assertIsEnabled()
            assertEquals(listOf("approve alpha"), sent)
        } finally {
            DecisionClaimStore.release(context, claimed.id, binding, Decision.Deny)
        }
    }

    @Test fun requiredPromptCannotBeSkippedOnUnenrolledEmulator() {
        // The disposable test device has no PIN or biometric enrolled.
        org.junit.Assume.assumeFalse(context.getSystemService(android.app.KeyguardManager::class.java).isDeviceSecure)
        biometricHost = "bravo"
        screen {
            compose.onNodeWithText("Approve all").performClick()
            waitFor("alpha", false)
            compose.waitUntil(8000) { compose.onAllNodesWithText("Approve all").fetchSemanticsNodes().isNotEmpty() }
            compose.onNodeWithText(line("bravo")).assertIsDisplayed()
            compose.onNodeWithText(line("charlie")).assertIsDisplayed()
            assertEquals(listOf("approve alpha"), sent)
            assertEquals(listOf("alpha"), attempted)
        }
    }

    @Test fun notificationBodySelectsItsRowAndNeverDecides() {
        rows = (1..9).map { "server$it" }
        // A notification replaces the launcher intent, so ActivityScenario loses lifecycle tracking.
        val activity = instrumentation.startActivitySync(
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        )
        try {
            waitFor("server1")
            compose.waitUntil(8000) { notifications.activeNotifications.any { it.tag?.endsWith("server9") == true } }
            notifications.activeNotifications.single { it.tag?.endsWith("server9") == true }
                .notification.contentIntent.send()
            waitFor("server9")
            compose.onNodeWithText(line("server9")).assertIsDisplayed()
            assertTrue(attempted.isEmpty())
        } finally {
            instrumentation.runOnMainSync { activity.finish() }
            instrumentation.waitForIdleSync()
        }
    }
}
