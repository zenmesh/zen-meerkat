// Copyright 2026 Zen Mesh. All rights reserved.

package cli

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
)

// THE ONE-COMMAND PATH (the 0.2.7 discovery): the kev report finds the
// zen-meerkat Service by the chart's standard label and reaches the API
// through the API server's service-proxy subresource — no port-forward,
// no --server. These tests pin the DISCOVERY halves: the label wins, the
// name fallback covers non-standard installs, and the not-found error
// names exactly what was searched.
func discoveryClient(t *testing.T, services ...unstructured.Unstructured) *kevClient {
	t.Helper()
	listKind := "ServiceList"
	scheme := runtime.NewScheme()
	if err := metav1.AddMetaToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme,
		map[schema.GroupVersionResource]string{
			{Group: "", Version: "v1", Resource: "services"}: listKind,
		}, toObjects(services)...)
	return &kevClient{dyn: dyn}
}

func toObjects(items []unstructured.Unstructured) []runtime.Object {
	out := make([]runtime.Object, 0, len(items))
	for i := range items {
		out = append(out, &items[i])
	}
	return out
}

func svc(ns, name string, labels map[string]string, port int64) unstructured.Unstructured {
	u := unstructured.Unstructured{}
	u.SetAPIVersion("v1")
	u.SetKind("Service")
	u.SetNamespace(ns)
	u.SetName(name)
	u.SetLabels(labels)
	u.Object["spec"] = map[string]interface{}{
		"clusterIP": "10.96.0.10",
		"ports": []interface{}{
			map[string]interface{}{"port": port, "protocol": "TCP"},
		},
	}
	return u
}

func TestDiscoverMeerkatService_LabelWins(t *testing.T) {
	c := discoveryClient(t,
		svc("meerkat", "zen-meerkat-zen-meerkat",
			map[string]string{"app.kubernetes.io/name": "zen-meerkat"}, 8080),
		svc("other", "some-other-svc", nil, 9090),
	)
	ns, name, port, err := discoverMeerkatService(c)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if ns != "meerkat" || name != "zen-meerkat-zen-meerkat" || port != 8080 {
		t.Fatalf("got %s/%s:%d, want meerkat/zen-meerkat-zen-meerkat:8080", ns, name, port)
	}
}

func TestDiscoverMeerkatService_NameFallback(t *testing.T) {
	// a non-helm install with no chart labels: the name still finds it
	c := discoveryClient(t,
		svc("prod", "zen-meerkat-api", nil, 8080),
	)
	ns, name, _, err := discoverMeerkatService(c)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if ns != "prod" || name != "zen-meerkat-api" {
		t.Fatalf("got %s/%s, want prod/zen-meerkat-api", ns, name)
	}
}

func TestDiscoverMeerkatService_AbsenceNamesWhatWasSearched(t *testing.T) {
	c := discoveryClient(t,
		svc("other", "unrelated", nil, 9090),
	)
	_, _, _, err := discoverMeerkatService(c)
	if err == nil {
		t.Fatal("absence must be a loud, specific error — never a pass")
	}
	for _, want := range []string{"app.kubernetes.io/name=zen-meerkat", "meerkat", "helm install"} {
		if !contains(err.Error(), want) {
			t.Errorf("the absence error must name %q; got: %s", want, err.Error())
		}
	}
}
