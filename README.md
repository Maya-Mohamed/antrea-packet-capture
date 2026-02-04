# Antrea PacketCapture Controller

A robust and efficient Kubernetes DaemonSet controller that performs on-demand packet captures on Pods using `tcpdump` and `nsenter`.

## Overview

This controller watches for the `tcpdump.antrea.io` annotation on Pods and automatically manages packet capture processes within the target Pod's network namespace. It is designed to be simple to understand while using professional-grade Kubernetes patterns.

### Key Features

- **Hybrid Architecture**: Combines a reliable Watch loop with advanced `nsenter` namespace isolation.
- **Namespace-Specific Capture**: Captures traffic directly inside the target Pod's network namespace, avoiding node-level noise.
- **Universal PID Discovery**: Scans `/proc` to identify container processes, making it compatible with any container runtime (containerd, Docker, etc.) without extra socket mounts.
- **Resource Efficient**: Uses a local-node watch pattern to minimize API server load.
- **Automatic Lifecycle Management**: Reliably starts, stops, and cleans up capture files based on annotation state.

## Architecture

The controller runs as a privileged DaemonSet with `hostPID: true`. 
1. It monitors Pods on its local node.
2. When annotated, it finds the host PID of the container by scanning `/proc/*/cgroup`.
3. It enters the Pod's network namespace using `nsenter`.
4. It executes `tcpdump` with the requested rotation settings (`-C 1M -W <N>`).

## Deliverables

- `main.go`: The Go controller implementation.
- `Dockerfile`: Multi-stage build based on Ubuntu 24.04.
- `daemonset.yaml`: Controller deployment manifest.
- `rbac.yaml`: Necessary permissions for Pod watching.
- `test-pod.yaml`: Sample pod for verification.
- `capture-test-pod.pcap`: Sample 94MB packet capture.
- `capture-output.txt`: Human-readable analysis of the capture.
- `pods.txt` & `pod-describe.txt`: Cluster state verification.

## Quick Start

### Build and Deploy
```bash
docker build -t capture-controller:v5.0 .
kind load docker-image capture-controller:v5.0
kubectl apply -f rbac.yaml
kubectl apply -f daemonset.yaml
