# Variables for easy updates
IMAGE_NAME = capture-controller:v5.0
KIND_CLUSTER = kind

.PHONY: all build load deploy test-pod clean help

help: ## Show this help message
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-15s\033[0m %s\n", $$1, $$2}'

all: build load deploy test-pod ## Run everything: build, load, and deploy

build: ## Build the Docker image
	docker build -t $(IMAGE_NAME) .

load: ## Load the image into the Kind cluster
	kind load docker-image $(IMAGE_NAME) --name $(KIND_CLUSTER)

deploy: ## Deploy RBAC and DaemonSet
	kubectl apply -f manifests/rbac.yaml
	kubectl apply -f manifests/daemonset.yaml

test-pod: ## Deploy the test traffic pod
	kubectl apply -f manifests/test-pod.yaml

clean: ## Remove all deployed resources
	kubectl delete -f manifests/test-pod.yaml --ignore-not-found
	kubectl delete -f manifests/daemonset.yaml --ignore-not-found
	kubectl delete -f manifests/rbac.yaml --ignore-not-found

verify: ## Check if the controller is running
	kubectl get pods -l app=packet-capture-controller
