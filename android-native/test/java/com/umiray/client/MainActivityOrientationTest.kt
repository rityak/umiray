package com.umiray.client

import android.content.pm.ActivityInfo
import android.content.res.Configuration
import android.view.Surface
import org.junit.Assert.assertEquals
import org.junit.Test

class MainActivityOrientationTest {
  @Test
  fun locksLandscapeRotations() {
    assertEquals(
      ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE,
      MainActivity.resolveLockedOrientation(Surface.ROTATION_0, Configuration.ORIENTATION_LANDSCAPE),
    )
    assertEquals(
      ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE,
      MainActivity.resolveLockedOrientation(Surface.ROTATION_90, Configuration.ORIENTATION_LANDSCAPE),
    )
    assertEquals(
      ActivityInfo.SCREEN_ORIENTATION_REVERSE_LANDSCAPE,
      MainActivity.resolveLockedOrientation(Surface.ROTATION_180, Configuration.ORIENTATION_LANDSCAPE),
    )
    assertEquals(
      ActivityInfo.SCREEN_ORIENTATION_REVERSE_LANDSCAPE,
      MainActivity.resolveLockedOrientation(Surface.ROTATION_270, Configuration.ORIENTATION_LANDSCAPE),
    )
  }

  @Test
  fun locksPortraitRotations() {
    assertEquals(
      ActivityInfo.SCREEN_ORIENTATION_PORTRAIT,
      MainActivity.resolveLockedOrientation(Surface.ROTATION_0, Configuration.ORIENTATION_PORTRAIT),
    )
    assertEquals(
      ActivityInfo.SCREEN_ORIENTATION_PORTRAIT,
      MainActivity.resolveLockedOrientation(Surface.ROTATION_270, Configuration.ORIENTATION_PORTRAIT),
    )
    assertEquals(
      ActivityInfo.SCREEN_ORIENTATION_REVERSE_PORTRAIT,
      MainActivity.resolveLockedOrientation(Surface.ROTATION_180, Configuration.ORIENTATION_PORTRAIT),
    )
    assertEquals(
      ActivityInfo.SCREEN_ORIENTATION_REVERSE_PORTRAIT,
      MainActivity.resolveLockedOrientation(Surface.ROTATION_90, Configuration.ORIENTATION_PORTRAIT),
    )
  }

  @Test
  fun fallsBackToLockedForUnknownValues() {
    assertEquals(
      ActivityInfo.SCREEN_ORIENTATION_LOCKED,
      MainActivity.resolveLockedOrientation(Surface.ROTATION_0, Configuration.ORIENTATION_UNDEFINED),
    )
    assertEquals(
      ActivityInfo.SCREEN_ORIENTATION_LOCKED,
      MainActivity.resolveLockedOrientation(-1, Configuration.ORIENTATION_PORTRAIT),
    )
    assertEquals(
      ActivityInfo.SCREEN_ORIENTATION_LOCKED,
      MainActivity.resolveLockedOrientation(-1, Configuration.ORIENTATION_LANDSCAPE),
    )
  }
}
