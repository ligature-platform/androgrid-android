package com.androgrid.worker.ui

import android.app.AlertDialog
import android.content.pm.ApplicationInfo
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Rect
import android.graphics.drawable.ColorDrawable
import android.text.InputType
import android.util.Log
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.TextView
import androidx.core.graphics.ColorUtils
import androidx.core.view.children
import androidx.work.Configuration
import androidx.work.testing.SynchronousExecutor
import androidx.work.testing.WorkManagerTestInitHelper
import com.androgrid.worker.AndroGridApplication
import com.androgrid.worker.telemetry.SharedPreferencesTaskLedgerRepository
import com.androgrid.worker.telemetry.TaskLedgerEntry
import com.androgrid.worker.telemetry.TaskLedgerStatus
import com.google.common.truth.Truth.assertThat
import com.google.common.truth.Truth.assertWithMessage
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowAlertDialog
import java.time.Duration
import kotlin.math.ceil
import kotlin.math.floor

/**
 * Robolectric lifecycle and configuration-change tests for [MainActivity] with [AndroGridApplication].
 *
 * Traces to: Section 6.1, [REQ-OP-002], [REQ-OP-003], [INV-003], [NFR-POW-001], ADR-008
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = AndroGridApplication::class)
class MainActivityTest {

    private lateinit var app: AndroGridApplication

    @Before
    fun setUp() {
        app = RuntimeEnvironment.getApplication() as AndroGridApplication
        app.applicationInfo.flags = app.applicationInfo.flags or ApplicationInfo.FLAG_DEBUGGABLE
        val config = Configuration.Builder()
            .setMinimumLoggingLevel(Log.DEBUG)
            .setExecutor(SynchronousExecutor())
            .build()
        WorkManagerTestInitHelper.initializeTestWorkManager(app, config)
        SharedPreferencesTaskLedgerRepository.resetForTesting()
    }

    @After
    fun tearDown() {
        SharedPreferencesTaskLedgerRepository.resetForTesting()
    }

    /** Checks the displayed manual enrollment form without submitting a connection. [REQ-OP-001] */
    @Test
    @Config(sdk = [28, 34], qualifiers = "notnight")
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun manualEndpointDialog_hasReadableControlsInLightAppearance() {
        assertManualEndpointContrast(android.R.style.Theme_Material_Light_NoActionBar, dark = false)
    }

    @Test
    @Config(sdk = [28, 34], qualifiers = "night")
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun manualEndpointDialog_hasReadableControlsInDarkAppearance() {
        assertManualEndpointContrast(android.R.style.Theme_Material_NoActionBar, dark = true)
    }

    private fun assertManualEndpointContrast(activityTheme: Int, dark: Boolean) {
        val controller = Robolectric.buildActivity(MainActivity::class.java)
        controller.get().setTheme(activityTheme)
        val activity = controller.create().start().resume().visible().get()
        try {
            activity.showManualEndpointDialog()
            Shadows.shadowOf(android.os.Looper.getMainLooper()).idleFor(Duration.ofMillis(32))
            val dialog = checkNotNull(ShadowAlertDialog.getLatestAlertDialog())
            try {
                val decor = checkNotNull(dialog.window).decorView as ViewGroup
                assertThat(decor.isAttachedToWindow).isTrue()
                val form = descendants(decor).filterIsInstance<ViewGroup>().first { group ->
                    group.children.count { it is EditText } == 4
                }
                val fields = form.children.filterIsInstance<EditText>().toList()
                val labels = form.children.filterIsInstance<TextView>().filterNot { it is EditText }.toList()
                val surface = drawFormSurface(decor, form)
                decor.dispatchWindowFocusChanged(true)
                assertThat(Color.alpha(surface)).isEqualTo(255)
                assertThat(ColorUtils.calculateLuminance(surface) < 0.5).isEqualTo(dark)
                assertThat(labels.map { it.text.toString() })
                    .containsExactly("Host Address:", "Port:", "Pairing Token:", "CA Fingerprint:").inOrder()
                assertThat(fields.map { it.inputType and InputType.TYPE_MASK_CLASS })
                    .containsExactly(
                        InputType.TYPE_CLASS_TEXT, InputType.TYPE_CLASS_NUMBER,
                        InputType.TYPE_CLASS_TEXT, InputType.TYPE_CLASS_TEXT
                    ).inOrder()

                val inputValues = listOf("192.0.2.10", "50051", "ab".repeat(32), "cd".repeat(32))
                fields.forEachIndexed { index, input ->
                    val other = fields[(index + 1) % fields.size]
                    assertThat(other.requestFocus()).isTrue()
                    assertThat(input.isFocused).isFalse()
                    val unfocusedLine = assertRenderedField(input, inputValues[index], surface, "unfocused field $index")
                    assertThat(input.requestFocus()).isTrue()
                    assertThat(input.isFocused).isTrue()
                    val focusedLine = assertRenderedField(input, inputValues[index], surface, "focused field $index")
                    assertThat(focusedLine).isNotEqualTo(unfocusedLine)
                    assertRenderedSelection(input, surface, "selected field $index")

                    val label = labels[index]
                    withControlBitmap(label, surface) { bitmap ->
                        val ink = renderedColor(bitmap, textBand(label), label.currentTextColor)
                        assertContrast("label $index", ink, surface, 4.5)
                    }
                    assertThat(labels[index].labelFor).isEqualTo(input.id)
                }
                assertThat(fields.map { it.text.toString() }).containsExactlyElementsIn(inputValues).inOrder()
                assertUnreadableFieldIsDetected(fields.first(), surface)
                assertThat(dialog.getButton(AlertDialog.BUTTON_POSITIVE).text.toString()).isEqualTo("Probe & Connect")
                dialog.getButton(AlertDialog.BUTTON_NEGATIVE).performClick()
                Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
                assertThat(dialog.isShowing).isFalse()
            } finally {
                dialog.dismiss()
            }
        } finally {
            controller.pause().stop().destroy()
        }
    }

    private fun descendants(view: View): Sequence<View> = sequence {
        yield(view)
        if (view is ViewGroup) {
            for (child in view.children) yieldAll(descendants(child))
        }
    }

    private fun drawFormSurface(decor: ViewGroup, form: View): Int {
        val width = 600
        val height = 900
        decor.measure(
            View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(height, View.MeasureSpec.EXACTLY)
        )
        decor.layout(0, 0, width, height)
        val left = form.paddingLeft / 2
        val top = form.paddingTop / 2
        val sample = Rect(left, top, left + 1, top + 1)
        decor.offsetDescendantRectToMyCoords(form, sample)
        val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        return try {
            decor.draw(Canvas(bitmap))
            bitmap.getPixel(sample.left, sample.top)
        } finally {
            bitmap.recycle()
        }
    }

    private fun assertRenderedField(input: EditText, value: String, surface: Int, description: String): Int {
        input.text.clear()
        assertThat(input.hint.toString()).isNotEmpty()
        withControlBitmap(input, surface) { bitmap ->
            val band = textBand(input)
            val background = bitmap.getPixel(band.right - 2, band.top)
            assertContrast("$description hint", renderedColor(bitmap, band, input.currentHintTextColor), background, 4.5)
        }

        input.setText(value)
        return withControlBitmap(input, surface) { bitmap ->
            val band = textBand(input)
            val background = bitmap.getPixel(band.right - 2, band.top)
            assertContrast("$description text", renderedColor(bitmap, band, input.currentTextColor), background, 4.5)

            val tint = checkNotNull(input.backgroundTintList)
            val line = Rect(bitmap.width / 4, band.bottom, bitmap.width * 3 / 4, bitmap.height)
            val drawnLine = renderedColor(bitmap, line, tint.getColorForState(input.drawableState, tint.defaultColor))
            assertContrast("$description indicator", drawnLine, background, 3.0)
            drawnLine
        }
    }

    private fun assertRenderedSelection(input: EditText, surface: Int, description: String) {
        val background = withControlBitmap(input, surface) { bitmap ->
            val band = textBand(input)
            bitmap.getPixel(band.right - 2, band.top)
        }
        input.setSelection(0, input.length())
        withControlBitmap(input, surface) { bitmap ->
            val band = textBand(input)
            val expected = ColorUtils.compositeColors(input.highlightColor, background)
            val selection = renderedColor(bitmap, band, expected)
            assertWithMessage("$description selection was painted").that(colorDistance(selection, expected)).isAtMost(300)
            assertThat(selection).isNotEqualTo(background)
            val text = renderedColor(bitmap, band, input.currentTextColor)
            assertContrast("$description text", text, selection, 4.5)
        }
    }

    private fun assertUnreadableFieldIsDetected(input: EditText, surface: Int) {
        val originalBackground = input.background
        val originalTint = input.backgroundTintList
        try {
            input.backgroundTintList = null
            input.background = ColorDrawable(input.currentTextColor)
            withControlBitmap(input, surface) { bitmap ->
                val band = textBand(input)
                val background = bitmap.getPixel(band.right - 2, band.top)
                val text = renderedColor(bitmap, band, input.currentTextColor)
                assertThat(background).isNotEqualTo(surface)
                assertThat(ColorUtils.calculateContrast(text, background)).isLessThan(4.5)
            }
        } finally {
            input.background = originalBackground
            input.backgroundTintList = originalTint
        }
    }

    private fun <T> withControlBitmap(view: View, surface: Int, measure: (Bitmap) -> T): T {
        val width = view.width
        val height = view.height
        view.measure(
            View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(height, View.MeasureSpec.EXACTLY)
        )
        view.layout(view.left, view.top, view.left + width, view.top + height)
        val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        return try {
            bitmap.eraseColor(surface)
            val canvas = Canvas(bitmap)
            // Use the same viewport origin as the parent when drawing a scrolled child.
            canvas.translate(-view.scrollX.toFloat(), -view.scrollY.toFloat())
            view.draw(canvas)
            measure(bitmap)
        } finally {
            bitmap.recycle()
        }
    }

    private fun textBand(view: TextView): Rect = Rect(
        view.totalPaddingLeft,
        (view.baseline + floor(view.paint.ascent()).toInt()).coerceAtLeast(0),
        view.width - view.totalPaddingRight,
        (view.baseline + ceil(view.paint.descent()).toInt() + 1).coerceAtMost(view.height)
    )

    // Pick the painted color closest to the control's resolved foreground inside its own region.
    // When the mark is absent this returns its background, so contrast checks fail.
    private fun renderedColor(bitmap: Bitmap, bounds: Rect, expected: Int): Int {
        val pixels = IntArray(bounds.width() * bounds.height())
        bitmap.getPixels(pixels, 0, bounds.width(), bounds.left, bounds.top, bounds.width(), bounds.height())
        return checkNotNull(pixels.minByOrNull { colorDistance(it, expected) })
    }

    private fun colorDistance(first: Int, second: Int): Int {
        val red = Color.red(first) - Color.red(second)
        val green = Color.green(first) - Color.green(second)
        val blue = Color.blue(first) - Color.blue(second)
        return red * red + green * green + blue * blue
    }

    private fun assertContrast(control: String, foreground: Int, surface: Int, minimum: Double) {
        val resolved = ColorUtils.compositeColors(foreground, surface)
        assertWithMessage("$control contrast").that(ColorUtils.calculateContrast(resolved, surface)).isAtLeast(minimum)
    }

    @Test
    fun testActivityRecreate_preservesLedgerCountsAndComputeActiveState() {
        runBlocking {
            // Record a completed and a failed task in the durable application ledger
            app.taskLedgerRepository.recordTaskExecution(
                TaskLedgerEntry(
                    taskId = "task-rot-1",
                    runAttempt = 1,
                    route = "WIFI_LAN",
                    status = TaskLedgerStatus.COMPLETED,
                    exitCode = 0,
                    errorCode = "",
                    executionDurationMs = 20L,
                    completedAtEpochMs = 1000L
                )
            )
            app.taskLedgerRepository.recordTaskExecution(
                TaskLedgerEntry(
                    taskId = "task-rot-2",
                    runAttempt = 1,
                    route = "CELLULAR_WAN",
                    status = TaskLedgerStatus.FAILED,
                    exitCode = 2,
                    errorCode = "ERR_TEST",
                    executionDurationMs = 15L,
                    completedAtEpochMs = 2000L
                )
            )
        }

        val controller = Robolectric.buildActivity(MainActivity::class.java)
        val activity = controller.create().start().resume().get()
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

        activity.getDashboardViewModel().startParticipation()
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

        assertThat(activity.getDashboardViewModel().uiState.value.isComputeActive).isTrue()
        assertThat(activity.getDashboardViewModel().uiState.value.tasksCompletedCount).isEqualTo(1)
        assertThat(activity.getDashboardViewModel().uiState.value.tasksFailedCount).isEqualTo(1)

        // Simulate configuration change (rotation) via Robolectric recreate()
        controller.recreate()
        val recreated = controller.get()
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

        val recreatedState = recreated.getDashboardViewModel().uiState.value
        assertThat(recreatedState.isComputeActive).isTrue()
        assertThat(recreatedState.tasksCompletedCount).isEqualTo(1)
        assertThat(recreatedState.tasksFailedCount).isEqualTo(1)
        assertThat(recreatedState.recentEntries).hasSize(2)

        // Clean up active participation
        recreated.getDashboardViewModel().stopParticipation()
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
        controller.pause().stop().destroy()
    }
}
