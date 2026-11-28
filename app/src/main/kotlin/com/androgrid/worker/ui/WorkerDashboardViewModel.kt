package com.androgrid.worker.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.androgrid.v1.NetworkTransportType
import com.androgrid.worker.capability.BatteryStatusProvider
import com.androgrid.worker.capability.DeviceCapabilityProvider
import com.androgrid.worker.network.ClusterDiscoveryManager
import com.androgrid.worker.network.ClusterSettingsRepository
import com.androgrid.worker.network.DiscoveredCluster
import com.androgrid.worker.network.NetworkRoute
import com.androgrid.worker.network.PreFlightProbeResult
import com.androgrid.worker.network.SocketReachabilityProber
import com.androgrid.worker.service.WorkerLifecycleCoordinator
import com.androgrid.worker.service.WorkerParticipationController
import com.androgrid.worker.telemetry.DeviceThermalStatusListener
import com.androgrid.worker.telemetry.InMemoryTaskLedgerRepository
import com.androgrid.worker.telemetry.TaskLedgerRepository
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/**
 * ViewModel managing worker dashboard UI state and user participation lifecycle.
 *
 * Traces to: Section 6.1, [REQ-VER-001], [REQ-VER-002], [INV-003], [NFR-POW-001], ADR-008
 */
class WorkerDashboardViewModel(
    private val nodeId: String,
    private val routeFlow: StateFlow<NetworkRoute>,
    private val capabilityProvider: DeviceCapabilityProvider,
    private val batteryProvider: BatteryStatusProvider,
    private val coordinator: WorkerLifecycleCoordinator,
    private val thermalStatusListener: DeviceThermalStatusListener? = null,
    private val ledgerRepository: TaskLedgerRepository = InMemoryTaskLedgerRepository(),
    private val participationController: WorkerParticipationController? = null,
    private val discoveryManager: ClusterDiscoveryManager? = null,
    private val settingsRepository: ClusterSettingsRepository? = null
) : ViewModel() {

    val discoveredClusters: StateFlow<List<DiscoveredCluster>> =
        discoveryManager?.discoveredClusters ?: MutableStateFlow(emptyList())

    private val _uiState = MutableStateFlow(createInitialState())
    val uiState: StateFlow<WorkerDashboardState> = _uiState.asStateFlow()

    private var isUiVisible: Boolean = true
    private var probeGeneration: Long = 0L
    private var probeJob: Job? = null
    private var fallbackTimerJob: Job? = null
    private var lastProbedEndpoint: String? = null

    init {
        // Observe route transitions
        viewModelScope.launch {
            routeFlow.collect { route ->
                onRouteChanged(route)
            }
        }

        // Observe cluster settings transitions for credential status
        if (settingsRepository != null) {
            viewModelScope.launch {
                settingsRepository.settingsFlow.collect { settings ->
                    val configured = settings.hasMtlsCredentials
                    _uiState.update { it.copy(isConfigured = configured) }
                    updateDiscoveryState()
                }
            }
        }

        // Observe thermal status transitions
        viewModelScope.launch {
            thermalStatusListener?.thermalStatusFlow?.collect { thermalStatus ->
                val battery = batteryProvider.getBatteryStatus()
                _uiState.update { state ->
                    state.copy(
                        batteryPercent = battery.levelPercent,
                        isCharging = battery.isCharging,
                        batteryTemperatureCelsius = battery.temperatureCelsius,
                        thermalStatus = thermalStatus
                    )
                }
            }
        }

        // Observe durable task execution ledger updates
        viewModelScope.launch {
            ledgerRepository.ledgerSnapshot.collect { snapshot ->
                _uiState.update { state ->
                    state.copy(
                        tasksCompletedCount = snapshot.tasksCompletedCount,
                        tasksFailedCount = snapshot.tasksFailedCount,
                        recentEntries = snapshot.recentEntries
                    )
                }
            }
        }

        // Observe Application-scoped compute participation state
        viewModelScope.launch {
            participationController?.isComputeActive?.collect { active ->
                _uiState.update { state ->
                    state.copy(isComputeActive = active)
                }
            }
        }

        // Observe discovered cluster state flow
        viewModelScope.launch {
            discoveredClusters.collect { clusters ->
                val wasEmpty = _uiState.value.discoveredClusters.isEmpty()
                val isNowEmpty = clusters.isEmpty()

                _uiState.update { state ->
                    state.copy(discoveredClusters = clusters)
                }

                if (!isNowEmpty) {
                    cancelDiscoveryFallbackTimer()
                    val shouldAutoProbe = isUiVisible &&
                        _uiState.value.route is NetworkRoute.LanConnected &&
                        !_uiState.value.isConfigured
                    if (shouldAutoProbe) {
                        val first = clusters.first()
                        val endpoint = first.endpoint()
                        if (endpoint != lastProbedEndpoint) {
                            lastProbedEndpoint = endpoint
                            submitProbe(first.host, first.port)
                        }
                    }
                } else {
                    lastProbedEndpoint = null
                    cancelProbe()
                    if (!wasEmpty && isNowEmpty && isUiVisible) {
                        startDiscoveryFallbackTimerIfNeeded()
                    }
                }
            }
        }
    }

    private fun createInitialState(): WorkerDashboardState {
        val caps = capabilityProvider.buildCapabilities(
            currentTransport = NetworkTransportType.NETWORK_TRANSPORT_UNSPECIFIED,
            isMetered = false
        )
        val battery = batteryProvider.getBatteryStatus()
        val thermalStatus = thermalStatusListener?.currentThermalStatus ?: 0
        val ledgerSnapshot = ledgerRepository.ledgerSnapshot.value
        val initialConfigured = settingsRepository?.getSettings()?.hasMtlsCredentials ?: false

        return WorkerDashboardState(
            nodeId = nodeId,
            route = NetworkRoute.Offline,
            isComputeActive = participationController?.isComputeActive?.value ?: false,
            isRooted = caps.isRooted,
            cpuCores = caps.cpuCores,
            totalRamBytes = caps.totalRamBytes,
            osVersion = caps.osVersion,
            abi = caps.abi,
            batteryPercent = battery.levelPercent,
            isCharging = battery.isCharging,
            batteryTemperatureCelsius = battery.temperatureCelsius,
            thermalStatus = thermalStatus,
            tasksCompletedCount = ledgerSnapshot.tasksCompletedCount,
            tasksFailedCount = ledgerSnapshot.tasksFailedCount,
            recentEntries = ledgerSnapshot.recentEntries,
            statusBannerText = "Offline: Execution Paused",
            discoveredClusters = discoveryManager?.discoveredClusters?.value ?: emptyList(),
            isConfigured = initialConfigured
        )
    }

    private fun onRouteChanged(route: NetworkRoute) {
        val bannerText = when (route) {
            is NetworkRoute.LanConnected -> "LAN Connected: Wi-Fi Direct Sync Active"
            is NetworkRoute.CellularWan -> "Cellular WAN: Disconnected Spot Execution"
            is NetworkRoute.Offline -> "Offline: Execution Paused"
        }

        val battery = batteryProvider.getBatteryStatus()
        val thermalStatus = thermalStatusListener?.currentThermalStatus ?: _uiState.value.thermalStatus
        val nextEpoch = _uiState.value.networkSessionEpoch + 1L

        cancelProbe()
        cancelDiscoveryFallbackTimer()

        _uiState.update { state ->
            state.copy(
                route = route,
                networkSessionEpoch = nextEpoch,
                statusBannerText = bannerText,
                batteryPercent = battery.levelPercent,
                isCharging = battery.isCharging,
                batteryTemperatureCelsius = battery.temperatureCelsius,
                thermalStatus = thermalStatus
            )
        }

        updateDiscoveryState()

        // Fallback when running without Application-scoped participationController (unit tests)
        if (participationController == null && _uiState.value.isComputeActive) {
            coordinator.handleRouteTransition(route)
        }
    }

    private fun updateDiscoveryState() {
        val shouldDiscover = isUiVisible &&
            _uiState.value.route is NetworkRoute.LanConnected &&
            !_uiState.value.isConfigured

        if (shouldDiscover) {
            discoveryManager?.startDiscovery()
            startDiscoveryFallbackTimerIfNeeded()
        } else {
            discoveryManager?.stopDiscovery()
            cancelDiscoveryFallbackTimer()
            cancelProbe()
        }
    }

    private fun startDiscoveryFallbackTimerIfNeeded() {
        if (isUiVisible &&
            !_uiState.value.isConfigured &&
            _uiState.value.route is NetworkRoute.LanConnected &&
            _uiState.value.discoveredClusters.isEmpty()
        ) {
            if (fallbackTimerJob == null || fallbackTimerJob?.isCompleted == true) {
                fallbackTimerJob = viewModelScope.launch {
                    delay(10000L)
                    if (isUiVisible &&
                        !_uiState.value.isConfigured &&
                        _uiState.value.route is NetworkRoute.LanConnected &&
                        _uiState.value.discoveredClusters.isEmpty()
                    ) {
                        _uiState.update { it.copy(discoveryFallbackTriggered = true) }
                    }
                }
            }
        }
    }

    private fun cancelDiscoveryFallbackTimer() {
        fallbackTimerJob?.cancel()
        fallbackTimerJob = null
        _uiState.update { it.copy(discoveryFallbackTriggered = false) }
    }

    /**
     * Submits a non-blocking TCP socket reachability probe with generation and target tracking.
     * Cancels any in-flight probe session and updates state upon completion.
     */
    fun submitProbe(
        host: String,
        port: Int,
        timeoutMs: Int = 2000,
        onComplete: ((PreFlightProbeResult, Long) -> Unit)? = null
    ): Long {
        val gen = ++probeGeneration
        probeJob?.cancel()
        _uiState.update { state ->
            state.copy(
                activeProbe = ActiveProbe(
                    targetHost = host,
                    targetPort = port,
                    generation = gen,
                    result = null,
                    isProbing = true
                )
            )
        }
        probeJob = viewModelScope.launch {
            val result = SocketReachabilityProber.probe(host, port, timeoutMs)
            if (gen == probeGeneration) {
                _uiState.update { state ->
                    if (state.activeProbe?.generation == gen) {
                        state.copy(
                            activeProbe = state.activeProbe.copy(
                                result = result,
                                isProbing = false
                            )
                        )
                    } else {
                        state
                    }
                }
                onComplete?.invoke(result, gen)
            }
        }
        return gen
    }

    /** Overload for callers who only inspect the result without generation handling. */
    fun submitProbe(
        host: String,
        port: Int,
        timeoutMs: Int = 2000,
        onCompleteSimple: ((PreFlightProbeResult) -> Unit)?
    ): Long = submitProbe(host, port, timeoutMs) { result, _ -> onCompleteSimple?.invoke(result) }

    /**
     * Confirms that an action was dispatched for the currently valid probe generation and target.
     * Rejects delayed actions if the generation has been invalidated or superseded.
     */
    fun confirmAndExecute(
        expectedGeneration: Long,
        targetHost: String,
        targetPort: Int,
        action: () -> Unit
    ): Boolean {
        if (expectedGeneration != probeGeneration) {
            return false
        }
        val current = _uiState.value.activeProbe ?: return false
        if (current.generation != expectedGeneration ||
            current.targetHost != targetHost ||
            current.targetPort != targetPort
        ) {
            return false
        }
        action()
        return true
    }

    /**
     * Cancels any active probe session and invalidates active probe generation.
     */
    fun cancelProbe() {
        probeGeneration++
        probeJob?.cancel()
        probeJob = null
        lastProbedEndpoint = null
        _uiState.update { it.copy(activeProbe = null) }
    }

    fun onUiStarted() {
        isUiVisible = true
        updateDiscoveryState()
    }

    fun onUiStopped() {
        isUiVisible = false
        discoveryManager?.stopDiscovery()
        cancelDiscoveryFallbackTimer()
        cancelProbe()
    }

    /**
     * User initiates edge compute participation.
     */
    fun startParticipation() {
        if (participationController != null) {
            participationController.startParticipation()
        } else {
            _uiState.update { it.copy(isComputeActive = true) }
            coordinator.start(viewModelScope)
            coordinator.handleRouteTransition(_uiState.value.route)
        }
    }

    /**
     * User pauses edge compute participation.
     */
    fun stopParticipation() {
        if (participationController != null) {
            participationController.stopParticipation()
        } else {
            _uiState.update { it.copy(isComputeActive = false) }
            coordinator.stop()
            coordinator.handleRouteTransition(NetworkRoute.Offline)
        }
    }

    override fun onCleared() {
        super.onCleared()
        discoveryManager?.stopDiscovery()
    }
}
