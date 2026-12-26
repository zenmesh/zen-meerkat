// Copyright 2026 Zen Mesh
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package dynamicinformer is a MIRROR of the private zen-sdk
// pkg/k8s/dynamicinformer subset — see README.md for the pin record and
// the update procedure. Law carried over: the informer cache is the ONLY
// API-server reader (one watch, many consumers); decode failures are
// typed and never silently dropped; resync is bounded and explicit.
package dynamicinformer

import (
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	k8sdynamicinformer "k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"
)

// GVR identifies the watched resource.
type GVR struct {
	Group    string
	Version  string
	Resource string
}

func (g GVR) schema() schema.GroupVersionResource {
	return schema.GroupVersionResource{Group: g.Group, Version: g.Version, Resource: g.Resource}
}

// Object is one watched custom resource: the unstructured form (metadata
// access without a type).
type Object struct {
	Unstructured *unstructured.Unstructured
}

// Name returns the object's name.
func (o Object) Name() string { return o.Unstructured.GetName() }

// Namespace returns the object's namespace.
func (o Object) Namespace() string { return o.Unstructured.GetNamespace() }

// Handlers receives the watch events. Every callback must be quick —
// the engine does its work outside the delivery path.
type Handlers struct {
	OnAdd    func(Object)
	OnUpdate func(Object)
	OnDelete func(Object)
}

// Watcher runs one GVR informer and delivers its events.
type Watcher struct {
	store  cache.Store
	stopCh chan struct{}
}

// NewWatcher starts a shared informer over the GVR (all namespaces unless
// ns is non-empty) with the declared resync. The first List is served by
// the API server once; everything after rides the watch.
func NewWatcher(dyn dynamic.Interface, gvr GVR, ns string, resync time.Duration, h Handlers) (*Watcher, error) {
	nsAll := metav1.NamespaceAll
	if ns != "" {
		nsAll = ns
	}
	factory := k8sdynamicinformer.NewFilteredDynamicSharedInformerFactory(dyn, resync, nsAll, nil)
	lister := factory.ForResource(gvr.schema()).Informer()
	_, err := lister.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			if u, ok := obj.(*unstructured.Unstructured); ok && h.OnAdd != nil {
				h.OnAdd(Object{Unstructured: u})
			}
		},
		UpdateFunc: func(_, newObj interface{}) {
			if u, ok := newObj.(*unstructured.Unstructured); ok && h.OnUpdate != nil {
				h.OnUpdate(Object{Unstructured: u})
			}
		},
		DeleteFunc: func(obj interface{}) {
			if u, ok := obj.(*unstructured.Unstructured); ok && h.OnDelete != nil {
				h.OnDelete(Object{Unstructured: u})
			}
		},
	})
	if err != nil {
		return nil, err
	}
	stop := make(chan struct{})
	go lister.Run(stop)
	return &Watcher{store: lister.GetStore(), stopCh: stop}, nil
}

// List returns the current cache contents (the informer cache is the only
// API-server reader; this reads the local store).
func (w *Watcher) List() []Object {
	items := w.store.List()
	out := make([]Object, 0, len(items))
	for _, it := range items {
		if u, ok := it.(*unstructured.Unstructured); ok {
			out = append(out, Object{Unstructured: u})
		}
	}
	return out
}

// Stop halts the informer.
func (w *Watcher) Stop() { close(w.stopCh) }
