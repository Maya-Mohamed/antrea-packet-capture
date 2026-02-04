// main.go - OPTIMIZED VERSION
package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
)

const (
	CaptureAnnotation = "tcpdump.antrea.io"
	StopTimeout       = 5 * time.Second
)

type Controller struct {
	clientset kubernetes.Interface
	nodeName  string
	mu        sync.Mutex
	captures  map[string]*CaptureProcess
}

type CaptureProcess struct {
	cancel context.CancelFunc
	done   chan struct{}
}

func main() {
	nodeName := os.Getenv("NODE_NAME")
	if nodeName == "" {
		log.Fatal("NODE_NAME environment variable must be set")
	}

	// Graceful shutdown setup
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Println("Received shutdown signal")
		cancel()
	}()

	// Kubernetes client
	config, err := rest.InClusterConfig()
	if err != nil {
		log.Fatalf("Failed to get in-cluster config: %v", err)
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		log.Fatalf("Failed to create clientset: %v", err)
	}

	ctrl := &Controller{
		clientset: clientset,
		nodeName:  nodeName,
		captures:  make(map[string]*CaptureProcess),
	}

	// Create informer watching only pods on this node
	watchlist := cache.NewListWatchFromClient(
		clientset.CoreV1().RESTClient(),
		"pods",
		corev1.NamespaceAll,
		fields.OneTermEqualSelector("spec.nodeName", nodeName),
	)

	_, informer := cache.NewInformer(
		watchlist,
		&corev1.Pod{},
		30*time.Second, // Resync period
		cache.ResourceEventHandlerFuncs{
			AddFunc:    func(obj interface{}) { ctrl.syncPod(obj.(*corev1.Pod)) },
			UpdateFunc: func(old, new interface{}) { ctrl.syncPod(new.(*corev1.Pod)) },
			DeleteFunc: func(obj interface{}) { ctrl.handleDelete(obj) },
		},
	)

	stopCh := make(chan struct{})
	defer close(stopCh)

	log.Printf("Starting packet capture controller on node: %s", nodeName)
	go informer.Run(stopCh)

	if !cache.WaitForCacheSync(stopCh, informer.HasSynced) {
		log.Fatal("Failed to sync cache")
	}

	log.Println("Controller ready. Watching for pod annotations...")
	<-ctx.Done()

	// Cleanup on shutdown
	ctrl.cleanupAll()
	log.Println("Controller shutdown complete")
}

func (c *Controller) syncPod(pod *corev1.Pod) {
	// Skip if it's a system pod or has no IP
	if pod.Status.PodIP == "" {
		return
	}

	key := podKey(pod)

	c.mu.Lock()
	_, running := c.captures[key]
	c.mu.Unlock()

	annotationValue, hasAnnotation := pod.Annotations[CaptureAnnotation]

	if hasAnnotation && !running {
		numFiles, err := strconv.Atoi(annotationValue)
		if err != nil || numFiles <= 0 {
			log.Printf("Invalid annotation value '%s' for pod %s", annotationValue, pod.Name)
			return
		}
		c.startCapture(pod, numFiles)
	} else if !hasAnnotation && running {
		c.stopCapture(key, pod.Name)
	}
}

func (c *Controller) handleDelete(obj interface{}) {
	var pod *corev1.Pod
	switch t := obj.(type) {
	case *corev1.Pod:
		pod = t
	case cache.DeletedFinalStateUnknown:
		if p, ok := t.Obj.(*corev1.Pod); ok {
			pod = p
		} else {
			return
		}
	default:
		return
	}

	key := podKey(pod)
	c.stopCapture(key, pod.Name)
}

func (c *Controller) startCapture(pod *corev1.Pod, numFiles int) {
	key := podKey(pod)

	c.mu.Lock()
	if _, exists := c.captures[key]; exists {
		c.mu.Unlock()
		return // Already capturing
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	c.captures[key] = &CaptureProcess{
		cancel: cancel,
		done:   done,
	}
	c.mu.Unlock()

	log.Printf("Starting capture for pod %s (max files: %d)", pod.Name, numFiles)

	go func() {
		defer close(done)

		// Exact path from requirements
		captureFile := fmt.Sprintf("/captures/capture-%s.pcap", pod.Name)

		// Build tcpdump command with exact parameters from requirements
		cmd := exec.CommandContext(ctx, "tcpdump",
			"-C", "1000000", // Rotate files every 1MB
			"-W", strconv.Itoa(numFiles), // Max number of files
			"-w", captureFile, // Output file
			"-i", "any", // Capture on all interfaces
			"-U", // Packet-buffered output (critical!)
			"-v", // Verbose for debugging
		)

		// Capture stderr for debugging
		var stderr bytes.Buffer
		cmd.Stderr = &stderr

		if err := cmd.Start(); err != nil {
			log.Printf("Failed to start tcpdump for pod %s: %v", pod.Name, err)
			c.cleanupCapture(key)
			return
		}

		log.Printf("Capture started for pod %s (PID: %d)", pod.Name, cmd.Process.Pid)

		// Wait for command to complete
		err := cmd.Wait()
		if ctx.Err() == context.Canceled {
			log.Printf("Capture stopped for pod %s", pod.Name)
			c.deleteCaptureFiles(pod.Name)
		} else if err != nil {
			log.Printf("Capture for pod %s exited with error: %v\nStderr: %s",
				pod.Name, err, stderr.String())
		}

		c.cleanupCapture(key)
	}()
}

func (c *Controller) stopCapture(key, podName string) {
	c.mu.Lock()
	process, exists := c.captures[key]
	c.mu.Unlock()

	if !exists {
		return
	}

	log.Printf("Stopping capture for pod %s", podName)
	process.cancel()

	// Wait for cleanup with timeout
	select {
	case <-process.done:
		log.Printf("Capture successfully stopped for pod %s", podName)
	case <-time.After(StopTimeout):
		log.Printf("Timeout waiting for capture to stop for pod %s", podName)
	}
}

func (c *Controller) cleanupCapture(key string) {
	c.mu.Lock()
	delete(c.captures, key)
	c.mu.Unlock()
}

func (c *Controller) deleteCaptureFiles(podName string) {
	// Delete ALL pcap files (including rotated ones)
	pattern := fmt.Sprintf("/captures/capture-%s.pcap*", podName)
	files, err := filepath.Glob(pattern)
	if err != nil {
		log.Printf("Error finding capture files for pod %s: %v", podName, err)
		return
	}

	if len(files) == 0 {
		log.Printf("No capture files found for pod %s", podName)
		return
	}

	for _, file := range files {
		if err := os.Remove(file); err != nil {
			log.Printf("Error deleting capture file %s: %v", file, err)
		} else {
			log.Printf("Successfully deleted capture file: %s", file)
		}
	}
}

func (c *Controller) cleanupAll() {
	c.mu.Lock()
	defer c.mu.Unlock()

	for key, process := range c.captures {
		log.Printf("Stopping capture for %s during shutdown", key)
		process.cancel()
	}
	c.captures = make(map[string]*CaptureProcess)
}

func podKey(pod *corev1.Pod) string {
	return fmt.Sprintf("%s/%s", pod.Namespace, pod.Name)
}
