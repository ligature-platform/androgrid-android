package com.androgrid.worker.ui

import com.androgrid.v1.NetworkTransportType
import com.androgrid.worker.capability.BatteryStatus
import com.androgrid.worker.capability.BatteryStatusProvider
import com.androgrid.worker.capability.DeviceCapabilityProvider
import com.androgrid.worker.capability.RootChecker
import com.androgrid.worker.capability.SystemInfoProvider
import com.androgrid.worker.network.InMemoryClusterSettingsRepository
import com.androgrid.worker.network.NetworkRoute
import com.androgrid.worker.network.PreFlightProbeResult
import com.androgrid.worker.network.SocketReachabilityProber
import com.androgrid.worker.service.ServiceController
import com.androgrid.worker.service.WorkScheduler
import com.androgrid.worker.service.WorkerLifecycleCoordinator
import com.androgrid.worker.service.WorkerParticipationController
import com.androgrid.worker.telemetry.DeviceThermalStatusListener
import com.androgrid.worker.telemetry.InMemoryTaskLedgerRepository
import com.androgrid.worker.telemetry.TaskLedgerEntry
import com.androgrid.worker.telemetry.TaskLedgerStatus
import com.google.common.truth.Truth.assertThat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Before
import org.junit.Test
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Unit tests for Worker Dashboard ViewModel state and lifecycle actions.
 *
 * Traces to: Section 6.1, [REQ-VER-001], [REQ-VER-002]
 */
@OptIn(ExperimentalCoroutinesApi::class)
class WorkerDashboardViewModelTest {

    private val testDispatcher = StandardTestDispatcher()
    private var previousSocketConnector = SocketReachabilityProber.socketConnectorOverride

    private class FakeRootChecker(private val rooted: Boolean = false) : RootChecker {
        override fun isDeviceRooted(): Boolean = rooted
    }

    private class FakeSystemInfo : SystemInfoProvider {
        override fun availableProcessors(): Int = 8
        override fun totalMemoryBytes(): Long = 8L * 1024L * 1024L * 1024L
        override fun osVersion(): String = "14"
        override fun supportedAbi(): String = "arm64-v8a"
    }

    private class FakeBatteryProvider(
        var level: Int = 85,
        var charging: Boolean = false,
        var temp: Int = 0
    ) : BatteryStatusProvider {
        override fun getBatteryStatus(): BatteryStatus = BatteryStatus(level, charging, temp)
    }

    private class FakeThermalListener(
        override var currentThermalStatus: Int = 0
    ) : DeviceThermalStatusListener {
        val flow = MutableStateFlow(currentThermalStatus)
        override val thermalStatusFlow: StateFlow<Int> = flow
        override fun startListening() {}
        override fun stopListening() {}
        fun updateStatus(status: Int) {
            currentThermalStatus = status
            flow.value = status
        }
    }

    private class RecordingServiceController : ServiceController {
        val started = AtomicBoolean(false)
        val stopped = AtomicBoolean(false)
        override fun startWifiSyncService() { started.set(true); stopped.set(false) }
        override fun stopWifiSyncService() { stopped.set(true); started.set(false) }
    }

    private class RecordingWorkScheduler : WorkScheduler {
        val scheduled = AtomicBoolean(false)
        val cancelled = AtomicBoolean(false)
        override fun scheduleCellularSpotWork() { scheduled.set(true); cancelled.set(false) }
        override fun cancelCellularSpotWork() { cancelled.set(true); scheduled.set(false) }
    }

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
        previousSocketConnector = SocketReachabilityProber.socketConnectorOverride
        SocketReachabilityProber.socketConnectorOverride = { _, _, _, _ ->
            PreFlightProbeResult.Reachable
        }
    }

    @After
    fun tearDown() {
        try {
            testDispatcher.scheduler.advanceUntilIdle()
        } finally {
            SocketReachabilityProber.socketConnectorOverride = previousSocketConnector
            Dispatchers.resetMain()
        }
    }

    @Test
    fun testInitialState_reflectsHardwareAndOffline() = runTest {
        val routeFlow = MutableStateFlow<NetworkRoute>(NetworkRoute.Offline)
        val capabilityProvider = DeviceCapabilityProvider(FakeRootChecker(), FakeSystemInfo())
        val batteryProvider = FakeBatteryProvider()
        val coordinator = WorkerLifecycleCoordinator(
            routeFlow = routeFlow,
            serviceController = RecordingServiceController(),
            workScheduler = RecordingWorkScheduler()
        )

        val viewModel = WorkerDashboardViewModel(
            nodeId = "node_test_pixel",
            routeFlow = routeFlow,
            capabilityProvider = capabilityProvider,
            batteryProvider = batteryProvider,
            coordinator = coordinator
        )

        val state = viewModel.uiState.value
        assertThat(state.nodeId).isEqualTo("node_test_pixel")
        assertThat(state.cpuCores).isEqualTo(8)
        assertThat(state.osVersion).isEqualTo("14")
        assertThat(state.abi).isEqualTo("arm64-v8a")
        assertThat(state.isRooted).isFalse()
        assertThat(state.route).isEqualTo(NetworkRoute.Offline)
        assertThat(state.statusBannerText).contains("Offline")
    }

    @Test
    fun testRouteTransition_updatesBannerTextAndColor() = runTest {
        val routeFlow = MutableStateFlow<NetworkRoute>(NetworkRoute.Offline)
        val capabilityProvider = DeviceCapabilityProvider(FakeRootChecker(), FakeSystemInfo())
        val batteryProvider = FakeBatteryProvider()
        val coordinator = WorkerLifecycleCoordinator(
            routeFlow = routeFlow,
            serviceController = RecordingServiceController(),
            workScheduler = RecordingWorkScheduler()
        )

        val viewModel = WorkerDashboardViewModel(
            nodeId = "node_test_pixel",
            routeFlow = routeFlow,
            capabilityProvider = capabilityProvider,
            batteryProvider = batteryProvider,
            coordinator = coordinator
        )

        // Switch to LAN Connected
        routeFlow.value = NetworkRoute.LanConnected(isMetered = false)
        testScheduler.advanceUntilIdle()

        val lanState = viewModel.uiState.value
        assertThat(lanState.route).isInstanceOf(NetworkRoute.LanConnected::class.java)
        assertThat(lanState.statusBannerText).contains("LAN Connected")

        // Switch to Cellular WAN
        routeFlow.value = NetworkRoute.CellularWan(isMetered = true)
        testScheduler.advanceUntilIdle()

        val cellState = viewModel.uiState.value
        assertThat(cellState.route).isInstanceOf(NetworkRoute.CellularWan::class.java)
        assertThat(cellState.statusBannerText).contains("Cellular WAN")
    }

    @Test
    fun testParticipationControls_togglesActiveState() = runTest {
        val routeFlow = MutableStateFlow<NetworkRoute>(NetworkRoute.LanConnected(isMetered = false))
        val serviceController = RecordingServiceController()
        val workScheduler = RecordingWorkScheduler()
        val coordinator = WorkerLifecycleCoordinator(routeFlow, serviceController, workScheduler)

        val viewModel = WorkerDashboardViewModel(
            nodeId = "node_test_pixel",
            routeFlow = routeFlow,
            capabilityProvider = DeviceCapabilityProvider(FakeRootChecker(), FakeSystemInfo()),
            batteryProvider = FakeBatteryProvider(),
            coordinator = coordinator
        )

        // Initially inactive
        assertThat(viewModel.uiState.value.isComputeActive).isFalse()

        // Start participation
        viewModel.startParticipation()
        testScheduler.advanceUntilIdle()

        assertThat(viewModel.uiState.value.isComputeActive).isTrue()
        assertThat(serviceController.started.get()).isTrue()

        // Stop participation
        viewModel.stopParticipation()
        testScheduler.advanceUntilIdle()

        assertThat(viewModel.uiState.value.isComputeActive).isFalse()
        assertThat(serviceController.stopped.get()).isTrue()
    }

    @Test
    fun testTaskCounterIncrement_updatesCompletedCount() = runTest {
        val routeFlow = MutableStateFlow<NetworkRoute>(NetworkRoute.Offline)
        val ledger = InMemoryTaskLedgerRepository()
        val viewModel = WorkerDashboardViewModel(
            nodeId = "node_test",
            routeFlow = routeFlow,
            capabilityProvider = DeviceCapabilityProvider(FakeRootChecker(), FakeSystemInfo()),
            batteryProvider = FakeBatteryProvider(),
            coordinator = WorkerLifecycleCoordinator(routeFlow, RecordingServiceController(), RecordingWorkScheduler()),
            ledgerRepository = ledger
        )

        assertThat(viewModel.uiState.value.tasksCompletedCount).isEqualTo(0)

        ledger.recordTaskExecution(
            TaskLedgerEntry("t1", 1, "WIFI_LAN", TaskLedgerStatus.COMPLETED, 0, "", 10L, 100L)
        )
        ledger.recordTaskExecution(
            TaskLedgerEntry("t2", 1, "CELLULAR_WAN", TaskLedgerStatus.COMPLETED, 0, "", 15L, 200L)
        )
        testScheduler.advanceUntilIdle()

        assertThat(viewModel.uiState.value.tasksCompletedCount).isEqualTo(2)
    }

    @Test
    fun testThermalTelemetry_initialStateAndFormatting() = runTest {
        val routeFlow = MutableStateFlow<NetworkRoute>(NetworkRoute.Offline)
        val thermalListener = FakeThermalListener(currentThermalStatus = 0)
        val batteryProvider = FakeBatteryProvider(level = 80, charging = true, temp = 34)

        val viewModel = WorkerDashboardViewModel(
            nodeId = "node_test_pixel",
            routeFlow = routeFlow,
            capabilityProvider = DeviceCapabilityProvider(FakeRootChecker(), FakeSystemInfo()),
            batteryProvider = batteryProvider,
            coordinator = WorkerLifecycleCoordinator(routeFlow, RecordingServiceController(), RecordingWorkScheduler()),
            thermalStatusListener = thermalListener
        )

        val state = viewModel.uiState.value
        assertThat(state.batteryTemperatureCelsius).isEqualTo(34)
        assertThat(state.thermalStatus).isEqualTo(0)
        assertThat(state.batteryFormatted()).contains("34 C")
        assertThat(state.batteryFormatted()).contains("(Charging)")
        assertThat(state.thermalStatusFormatted()).isEqualTo("Nominal")
        assertThat(state.thermalBadgeColorHex()).isEqualTo("#2E7D32") // Green (< 35 C)

        // Test warning/yellow badge (35-38 C)
        val warningState = state.copy(batteryTemperatureCelsius = 36)
        assertThat(warningState.thermalBadgeColorHex()).isEqualTo("#F57F17") // Yellow

        // Test critical/red badge (> 38 C)
        val hotState = state.copy(batteryTemperatureCelsius = 40)
        assertThat(hotState.thermalBadgeColorHex()).isEqualTo("#C62828") // Red

        // Test severe thermal status red badge
        val severeState = state.copy(batteryTemperatureCelsius = 30, thermalStatus = 3)
        assertThat(severeState.thermalBadgeColorHex()).isEqualTo("#C62828") // Red
        assertThat(severeState.thermalStatusFormatted()).isEqualTo("Severe Throttling")
    }

    @Test
    fun testThermalStatusTransition_updatesUiState() = runTest {
        val routeFlow = MutableStateFlow<NetworkRoute>(NetworkRoute.Offline)
        val thermalListener = FakeThermalListener(currentThermalStatus = 0)
        val batteryProvider = FakeBatteryProvider(level = 90, charging = false, temp = 33)

        val viewModel = WorkerDashboardViewModel(
            nodeId = "node_test_pixel",
            routeFlow = routeFlow,
            capabilityProvider = DeviceCapabilityProvider(FakeRootChecker(), FakeSystemInfo()),
            batteryProvider = batteryProvider,
            coordinator = WorkerLifecycleCoordinator(routeFlow, RecordingServiceController(), RecordingWorkScheduler()),
            thermalStatusListener = thermalListener
        )

        assertThat(viewModel.uiState.value.thermalStatus).isEqualTo(0)

        // Transition thermal status to 3 (SEVERE)
        thermalListener.updateStatus(3)
        testScheduler.advanceUntilIdle()

        assertThat(viewModel.uiState.value.thermalStatus).isEqualTo(3)
        assertThat(viewModel.uiState.value.thermalBadgeColorHex()).isEqualTo("#C62828")
    }

    @Test
    fun testLedgerSnapshotUpdates_reflectCompletedFailedAndRecentEntriesWithoutClobberingRoute() = runTest {
        val routeFlow = MutableStateFlow<NetworkRoute>(NetworkRoute.Offline)
        val thermalListener = FakeThermalListener(currentThermalStatus = 0)
        val ledger = InMemoryTaskLedgerRepository()

        val viewModel = WorkerDashboardViewModel(
            nodeId = "node_test_pixel",
            routeFlow = routeFlow,
            capabilityProvider = DeviceCapabilityProvider(FakeRootChecker(), FakeSystemInfo()),
            batteryProvider = FakeBatteryProvider(),
            coordinator = WorkerLifecycleCoordinator(routeFlow, RecordingServiceController(), RecordingWorkScheduler()),
            thermalStatusListener = thermalListener,
            ledgerRepository = ledger
        )

        routeFlow.value = NetworkRoute.LanConnected(isMetered = false)
        ledger.recordTaskExecution(
            TaskLedgerEntry(
                taskId = "task-vm-1",
                runAttempt = 1,
                route = "WIFI_LAN",
                status = TaskLedgerStatus.COMPLETED,
                exitCode = 0,
                errorCode = "",
                executionDurationMs = 25L,
                completedAtEpochMs = 1000L
            )
        )
        ledger.recordTaskExecution(
            TaskLedgerEntry(
                taskId = "task-vm-2",
                runAttempt = 1,
                route = "CELLULAR_WAN",
                status = TaskLedgerStatus.FAILED,
                exitCode = 1,
                errorCode = "ERR_TRAP",
                executionDurationMs = 10L,
                completedAtEpochMs = 2000L
            )
        )
        testScheduler.advanceUntilIdle()

        val state = viewModel.uiState.value
        assertThat(state.route).isEqualTo(NetworkRoute.LanConnected(isMetered = false))
        assertThat(state.tasksCompletedCount).isEqualTo(1)
        assertThat(state.tasksFailedCount).isEqualTo(1)
        assertThat(state.recentEntries).hasSize(2)
        assertThat(state.recentEntries.first().taskId).isEqualTo("task-vm-2")
    }

    @Test
    fun testParticipationControllerDelegation_sharesActiveStateAcrossViewModels() = runTest {
        val routeFlow = MutableStateFlow<NetworkRoute>(NetworkRoute.LanConnected(isMetered = false))
        val serviceController = RecordingServiceController()
        val workScheduler = RecordingWorkScheduler()
        val coordinator = WorkerLifecycleCoordinator(routeFlow, serviceController, workScheduler)
        val controller = object : WorkerParticipationController {
            private val _active = MutableStateFlow(false)
            override val isComputeActive: StateFlow<Boolean> = _active
            override fun startParticipation() {
                _active.value = true
                serviceController.startWifiSyncService()
            }
            override fun stopParticipation() {
                _active.value = false
                serviceController.stopWifiSyncService()
            }
            override fun syncActiveFromServiceStart() {}
            override fun onUiStarted() {}
            override fun onUiStopped() {}
        }

        val vm1 = WorkerDashboardViewModel(
            nodeId = "node_test_pixel",
            routeFlow = routeFlow,
            capabilityProvider = DeviceCapabilityProvider(FakeRootChecker(), FakeSystemInfo()),
            batteryProvider = FakeBatteryProvider(),
            coordinator = coordinator,
            participationController = controller
        )

        vm1.startParticipation()
        testScheduler.advanceUntilIdle()
        assertThat(vm1.uiState.value.isComputeActive).isTrue()
        assertThat(serviceController.started.get()).isTrue()

        // Second ViewModel (simulating Activity recreation) observes the same active state
        val vm2 = WorkerDashboardViewModel(
            nodeId = "node_test_pixel",
            routeFlow = routeFlow,
            capabilityProvider = DeviceCapabilityProvider(FakeRootChecker(), FakeSystemInfo()),
            batteryProvider = FakeBatteryProvider(),
            coordinator = coordinator,
            participationController = controller
        )
        assertThat(vm2.uiState.value.isComputeActive).isTrue()

        vm2.stopParticipation()
        testScheduler.advanceUntilIdle()
        assertThat(vm1.uiState.value.isComputeActive).isFalse()
        assertThat(vm2.uiState.value.isComputeActive).isFalse()
    }

    private class FakeClusterDiscoveryManager : com.androgrid.worker.network.ClusterDiscoveryManager {
        val startCalls = java.util.concurrent.atomic.AtomicInteger(0)
        val stopCalls = java.util.concurrent.atomic.AtomicInteger(0)
        val clustersFlow = MutableStateFlow<List<com.androgrid.worker.network.DiscoveredCluster>>(emptyList())
        val discoveringFlow = MutableStateFlow(false)

        override val discoveredClusters: StateFlow<List<com.androgrid.worker.network.DiscoveredCluster>> = clustersFlow
        override val isDiscovering: StateFlow<Boolean> = discoveringFlow

        override fun startDiscovery() {
            if (discoveringFlow.value) return
            startCalls.incrementAndGet()
            discoveringFlow.value = true
        }

        override fun stopDiscovery() {
            if (!discoveringFlow.value) return
            stopCalls.incrementAndGet()
            discoveringFlow.value = false
            clustersFlow.value = emptyList()
        }
    }

    @Test
    fun testClusterDiscoveryIntegration_startsOnWifiAndHaltsOnCellularOrOffline() = runTest {
        val routeFlow = MutableStateFlow<NetworkRoute>(NetworkRoute.Offline)
        val fakeDiscovery = FakeClusterDiscoveryManager()
        val coordinator = WorkerLifecycleCoordinator(routeFlow, RecordingServiceController(), RecordingWorkScheduler())

        val viewModel = WorkerDashboardViewModel(
            nodeId = "node_discovery_test",
            routeFlow = routeFlow,
            capabilityProvider = DeviceCapabilityProvider(FakeRootChecker(), FakeSystemInfo()),
            batteryProvider = FakeBatteryProvider(),
            coordinator = coordinator,
            discoveryManager = fakeDiscovery
        )
        testScheduler.advanceUntilIdle()

        // Initially offline: discovery not started
        assertThat(fakeDiscovery.startCalls.get()).isEqualTo(0)
        assertThat(fakeDiscovery.stopCalls.get()).isEqualTo(0)

        // Route transitions to Wi-Fi LAN: discovery automatically activated
        routeFlow.value = NetworkRoute.LanConnected(isMetered = false)
        testScheduler.advanceUntilIdle()
        assertThat(fakeDiscovery.startCalls.get()).isEqualTo(1)

        // Simulate discovery of a cluster
        val cluster = com.androgrid.worker.network.DiscoveredCluster(
            serviceName = "orchestrator-1",
            host = "192.168.1.50",
            port = 50051,
            clusterName = "lab-cluster",
            version = "0.0.1",
            caFingerprint = "1234abcd"
        )
        fakeDiscovery.clustersFlow.value = listOf(cluster)
        testScheduler.advanceUntilIdle()

        assertThat(viewModel.discoveredClusters.value).hasSize(1)
        assertThat(viewModel.uiState.value.discoveredClusters).hasSize(1)
        assertThat(viewModel.uiState.value.discoveredClusters.first().clusterName).isEqualTo("lab-cluster")

        // Route switches to metered Cellular WAN: discovery automatically halted
        routeFlow.value = NetworkRoute.CellularWan(isMetered = true)
        testScheduler.advanceUntilIdle()
        assertThat(fakeDiscovery.stopCalls.get()).isEqualTo(1)
        assertThat(viewModel.discoveredClusters.value).isEmpty()
        assertThat(viewModel.uiState.value.discoveredClusters).isEmpty()
    }

    @Test
    fun testDiscoveryManager_doesNotStartWhenDeviceIsAlreadyConfigured() = runTest {
        val routeFlow = MutableStateFlow<NetworkRoute>(NetworkRoute.LanConnected(isMetered = false))
        val fakeDiscovery = FakeClusterDiscoveryManager()
        val coordinator = WorkerLifecycleCoordinator(routeFlow, RecordingServiceController(), RecordingWorkScheduler())
        val repo = InMemoryClusterSettingsRepository().apply {
            updateCertificates("CA_CERT", "CLIENT_CERT", "CLIENT_KEY")
        }

        val viewModel = WorkerDashboardViewModel(
            nodeId = "node_configured_test",
            routeFlow = routeFlow,
            capabilityProvider = DeviceCapabilityProvider(FakeRootChecker(), FakeSystemInfo()),
            batteryProvider = FakeBatteryProvider(),
            coordinator = coordinator,
            discoveryManager = fakeDiscovery,
            settingsRepository = repo
        )
        testScheduler.advanceUntilIdle()

        // Configured node must never start mDNS discovery, even on LAN
        assertThat(viewModel.uiState.value.isConfigured).isTrue()
        assertThat(fakeDiscovery.startCalls.get()).isEqualTo(0)
    }

    @Test
    fun testDiscoveryManager_stopsWhenUiGoesToBackground() = runTest {
        val routeFlow = MutableStateFlow<NetworkRoute>(NetworkRoute.LanConnected(isMetered = false))
        val fakeDiscovery = FakeClusterDiscoveryManager()
        val coordinator = WorkerLifecycleCoordinator(routeFlow, RecordingServiceController(), RecordingWorkScheduler())
        val repo = InMemoryClusterSettingsRepository()

        val viewModel = WorkerDashboardViewModel(
            nodeId = "node_lifecycle_test",
            routeFlow = routeFlow,
            capabilityProvider = DeviceCapabilityProvider(FakeRootChecker(), FakeSystemInfo()),
            batteryProvider = FakeBatteryProvider(),
            coordinator = coordinator,
            discoveryManager = fakeDiscovery,
            settingsRepository = repo
        )
        testScheduler.advanceUntilIdle()

        // Unconfigured on LAN: discovery started initially
        assertThat(fakeDiscovery.startCalls.get()).isEqualTo(1)
        assertThat(fakeDiscovery.stopCalls.get()).isEqualTo(0)

        // Activity backgrounded: onUiStopped called
        viewModel.onUiStopped()
        testScheduler.advanceUntilIdle()
        assertThat(fakeDiscovery.stopCalls.get()).isEqualTo(1)

        // Activity returned to foreground: onUiStarted called
        viewModel.onUiStarted()
        testScheduler.advanceUntilIdle()
        assertThat(fakeDiscovery.startCalls.get()).isEqualTo(2)
    }

    @Test
    fun testConfirmAndExecute_validatesTargetIdentityAndGeneration() = runTest {
        val routeFlow = MutableStateFlow<NetworkRoute>(NetworkRoute.LanConnected(isMetered = false))
        val fakeDiscovery = FakeClusterDiscoveryManager()
        val coordinator = WorkerLifecycleCoordinator(routeFlow, RecordingServiceController(), RecordingWorkScheduler())
        val repo = InMemoryClusterSettingsRepository()

        val viewModel = WorkerDashboardViewModel(
            nodeId = "node_confirm_test",
            routeFlow = routeFlow,
            capabilityProvider = DeviceCapabilityProvider(FakeRootChecker(), FakeSystemInfo()),
            batteryProvider = FakeBatteryProvider(),
            coordinator = coordinator,
            discoveryManager = fakeDiscovery,
            settingsRepository = repo
        )
        testScheduler.advanceUntilIdle()

        // Trigger probe to create active probe with generation 1
        viewModel.submitProbe("127.0.0.1", 50051, timeoutMs = 50)
        testScheduler.advanceUntilIdle()

        val active = viewModel.uiState.value.activeProbe
        assertThat(active).isNotNull()
        assertThat(active!!.targetHost).isEqualTo("127.0.0.1")
        assertThat(active.targetPort).isEqualTo(50051)
        val expectedGen = active.generation

        var executed = false
        // Valid execution: matching generation and target
        val confirmed = viewModel.confirmAndExecute(expectedGen, "127.0.0.1", 50051) {
            executed = true
        }
        assertThat(confirmed).isTrue()
        assertThat(executed).isTrue()

        // Invalid execution 1: obsolete generation
        var executedObsolete = false
        val confirmedObsolete = viewModel.confirmAndExecute(expectedGen - 1, "127.0.0.1", 50051) {
            executedObsolete = true
        }
        assertThat(confirmedObsolete).isFalse()
        assertThat(executedObsolete).isFalse()

        // Invalid execution 2: mismatched host/port target
        var executedWrongTarget = false
        val confirmedWrongTarget = viewModel.confirmAndExecute(expectedGen, "127.0.0.1", 50052) {
            executedWrongTarget = true
        }
        assertThat(confirmedWrongTarget).isFalse()
        assertThat(executedWrongTarget).isFalse()
    }

    @Test
    fun testOnUiStopped_cancelsActiveProbeAndInvalidatesState() = runTest {
        var probeStarted = false
        var probeCancelled = false
        SocketReachabilityProber.socketConnectorOverride = { _, _, _, _ ->
            probeStarted = true
            try {
                awaitCancellation()
            } finally {
                probeCancelled = true
            }
        }
        val routeFlow = MutableStateFlow<NetworkRoute>(NetworkRoute.LanConnected(isMetered = false))
        val fakeDiscovery = FakeClusterDiscoveryManager()
        val coordinator = WorkerLifecycleCoordinator(routeFlow, RecordingServiceController(), RecordingWorkScheduler())
        val repo = InMemoryClusterSettingsRepository()

        val viewModel = WorkerDashboardViewModel(
            nodeId = "node_stop_test",
            routeFlow = routeFlow,
            capabilityProvider = DeviceCapabilityProvider(FakeRootChecker(), FakeSystemInfo()),
            batteryProvider = FakeBatteryProvider(),
            coordinator = coordinator,
            discoveryManager = fakeDiscovery,
            settingsRepository = repo
        )
        testScheduler.advanceUntilIdle()

        try {
            viewModel.submitProbe("127.0.0.1", 50051, timeoutMs = 50)
            testScheduler.runCurrent()
            assertThat(probeStarted).isTrue()
            assertThat(viewModel.uiState.value.activeProbe).isNotNull()
        } finally {
            viewModel.onUiStopped()
            testScheduler.runCurrent()
        }

        assertThat(probeCancelled).isTrue()
        val activeAfterStop = viewModel.uiState.value.activeProbe
        assertThat(activeAfterStop).isNull()
    }

    @Test
    fun testRouteChange_incrementsSessionEpochAndInvalidatesProbes() = runTest {
        val routeFlow = MutableStateFlow<NetworkRoute>(NetworkRoute.LanConnected(isMetered = false))
        val fakeDiscovery = FakeClusterDiscoveryManager()
        val coordinator = WorkerLifecycleCoordinator(routeFlow, RecordingServiceController(), RecordingWorkScheduler())
        val repo = InMemoryClusterSettingsRepository()

        val viewModel = WorkerDashboardViewModel(
            nodeId = "node_epoch_test",
            routeFlow = routeFlow,
            capabilityProvider = DeviceCapabilityProvider(FakeRootChecker(), FakeSystemInfo()),
            batteryProvider = FakeBatteryProvider(),
            coordinator = coordinator,
            discoveryManager = fakeDiscovery,
            settingsRepository = repo
        )
        testScheduler.advanceUntilIdle()

        val initialEpoch = viewModel.uiState.value.networkSessionEpoch

        // Transition from Wi-Fi LAN to Cellular WAN
        routeFlow.value = NetworkRoute.CellularWan(isMetered = true)
        testScheduler.advanceUntilIdle()

        val newEpoch = viewModel.uiState.value.networkSessionEpoch
        assertThat(newEpoch).isGreaterThan(initialEpoch)
        assertThat(viewModel.uiState.value.activeProbe).isNull()
    }

    @Test
    fun testNetworkHandover_sameRouteTypeDifferentNetwork_incrementsEpochAndInvalidatesProbes() = runTest {
        val routeFlow = MutableStateFlow<NetworkRoute>(NetworkRoute.LanConnected(isMetered = false, networkId = "net-100"))
        val fakeDiscovery = FakeClusterDiscoveryManager()
        val coordinator = WorkerLifecycleCoordinator(routeFlow, RecordingServiceController(), RecordingWorkScheduler())
        val repo = InMemoryClusterSettingsRepository()

        val viewModel = WorkerDashboardViewModel(
            nodeId = "node_handover_test",
            routeFlow = routeFlow,
            capabilityProvider = DeviceCapabilityProvider(FakeRootChecker(), FakeSystemInfo()),
            batteryProvider = FakeBatteryProvider(),
            coordinator = coordinator,
            discoveryManager = fakeDiscovery,
            settingsRepository = repo
        )
        testScheduler.advanceUntilIdle()

        val oldGen = viewModel.submitProbe("127.0.0.1", 50051, timeoutMs = 50)
        testScheduler.advanceUntilIdle()

        val oldEpoch = viewModel.uiState.value.networkSessionEpoch

        // Transition to a different Wi-Fi network with identical LanConnected(false) classification
        routeFlow.value = NetworkRoute.LanConnected(isMetered = false, networkId = "net-200")
        testScheduler.advanceUntilIdle()

        val newEpoch = viewModel.uiState.value.networkSessionEpoch
        assertThat(newEpoch).isGreaterThan(oldEpoch)
        assertThat(viewModel.uiState.value.activeProbe).isNull()

        // Old confirmation action with old generation is rejected
        var executedOld = false
        val confirmedOld = viewModel.confirmAndExecute(oldGen, "127.0.0.1", 50051) {
            executedOld = true
        }
        assertThat(confirmedOld).isFalse()
        assertThat(executedOld).isFalse()

        // New probe on new network succeeds and can be confirmed
        val currentGen = viewModel.submitProbe("127.0.0.1", 50051, timeoutMs = 50)
        testScheduler.advanceUntilIdle()

        var executedNew = false
        val confirmedNew = viewModel.confirmAndExecute(currentGen, "127.0.0.1", 50051) {
            executedNew = true
        }
        assertThat(confirmedNew).isTrue()
        assertThat(executedNew).isTrue()
    }

    @Test
    fun testOnUiStopped_delayedProbeRejection() = runTest {
        val routeFlow = MutableStateFlow<NetworkRoute>(NetworkRoute.LanConnected(isMetered = false))
        val fakeDiscovery = FakeClusterDiscoveryManager()
        val coordinator = WorkerLifecycleCoordinator(routeFlow, RecordingServiceController(), RecordingWorkScheduler())
        val repo = InMemoryClusterSettingsRepository()

        val viewModel = WorkerDashboardViewModel(
            nodeId = "node_delayed_test",
            routeFlow = routeFlow,
            capabilityProvider = DeviceCapabilityProvider(FakeRootChecker(), FakeSystemInfo()),
            batteryProvider = FakeBatteryProvider(),
            coordinator = coordinator,
            discoveryManager = fakeDiscovery,
            settingsRepository = repo
        )
        testScheduler.advanceUntilIdle()

        val probeGen = viewModel.submitProbe("127.0.0.1", 50051, timeoutMs = 50)

        // Stop UI
        viewModel.onUiStopped()
        testScheduler.advanceUntilIdle()

        // Late confirmation must be rejected
        var executed = false
        val confirmed = viewModel.confirmAndExecute(probeGen, "127.0.0.1", 50051) {
            executed = true
        }
        assertThat(confirmed).isFalse()
        assertThat(executed).isFalse()
    }
}
