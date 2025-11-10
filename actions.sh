#!/bin/sh
kubectl create serviceaccount pod-reader-sa -n default
kubectl create serviceaccount pod-manager-sa -n default
kubectl create serviceaccount deployment-manager-sa -n default
kubectl create serviceaccount limited-writer-sa -n default
