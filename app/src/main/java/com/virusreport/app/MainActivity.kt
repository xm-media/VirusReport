package com.virusreport.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.activity.compose.BackHandler
import com.virusreport.app.ui.home.HomeScreen
import com.virusreport.app.ui.settings.SettingsScreen
import com.virusreport.app.ui.theme.VirusReportTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            VirusReportTheme {
                AppRoot()
            }
        }
    }
}

private enum class Route { HOME, SETTINGS }

@Composable
fun AppRoot() {
    var route by remember { mutableStateOf(Route.HOME) }

    BackHandler(enabled = route == Route.SETTINGS) {
        route = Route.HOME
    }

    AnimatedContent(
        targetState = route,
        transitionSpec = {
            if (targetState == Route.SETTINGS) {
                (slideInHorizontally(tween(280)) { it / 3 } + fadeIn(tween(280))) togetherWith
                    (slideOutHorizontally(tween(280)) { -it / 3 } + fadeOut(tween(280)))
            } else {
                (slideInHorizontally(tween(280)) { -it / 3 } + fadeIn(tween(280))) togetherWith
                    (slideOutHorizontally(tween(280)) { it / 3 } + fadeOut(tween(280)))
            }
        },
        label = "route"
    ) { screen ->
        androidx.compose.foundation.layout.Box(modifier = Modifier.fillMaxSize()) {
            when (screen) {
                Route.HOME -> HomeScreen(onOpenSettings = { route = Route.SETTINGS })
                Route.SETTINGS -> SettingsScreen(onBack = { route = Route.HOME })
            }
        }
    }
}
