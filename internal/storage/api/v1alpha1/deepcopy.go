// Copyright 2026 Zen Mesh. All rights reserved.

// DeepCopy methods for the storage types (hand-written: the types are
// small and stable; controller-codegen tooling is deliberately not a
// dependency of this module). Any new reference-typed field MUST extend
// DeepCopyInto here.
package v1alpha1

import (
	runtime "k8s.io/apimachinery/pkg/runtime"
)

func (in *ThreatEventSpec) DeepCopyInto(out *ThreatEventSpec) {
	*out = *in
	if in.References != nil {
		out.References = make([]string, len(in.References))
		copy(out.References, in.References)
	}
	if in.Components != nil {
		out.Components = make([]string, len(in.Components))
		copy(out.Components, in.Components)
	}
	if in.Actions != nil {
		out.Actions = make([]string, len(in.Actions))
		copy(out.Actions, in.Actions)
	}
}

func (in *ThreatEventSpec) DeepCopy() *ThreatEventSpec {
	if in == nil {
		return nil
	}
	out := new(ThreatEventSpec)
	in.DeepCopyInto(out)
	return out
}

func (in *ThreatEvent) DeepCopyInto(out *ThreatEvent) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	in.Spec.DeepCopyInto(&out.Spec)
}

func (in *ThreatEvent) DeepCopy() *ThreatEvent {
	if in == nil {
		return nil
	}
	out := new(ThreatEvent)
	in.DeepCopyInto(out)
	return out
}

func (in *ThreatEvent) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}

func (in *ThreatEventList) DeepCopyInto(out *ThreatEventList) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]ThreatEvent, len(in.Items))
		for i := range in.Items {
			in.Items[i].DeepCopyInto(&out.Items[i])
		}
	}
}

func (in *ThreatEventList) DeepCopy() *ThreatEventList {
	if in == nil {
		return nil
	}
	out := new(ThreatEventList)
	in.DeepCopyInto(out)
	return out
}

func (in *ThreatEventList) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}

func (in *CollectorRunSpec) DeepCopyInto(out *CollectorRunSpec) {
	*out = *in
}

func (in *CollectorRunSpec) DeepCopy() *CollectorRunSpec {
	if in == nil {
		return nil
	}
	out := new(CollectorRunSpec)
	in.DeepCopyInto(out)
	return out
}

func (in *CollectorRun) DeepCopyInto(out *CollectorRun) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	out.Spec = in.Spec
}

func (in *CollectorRun) DeepCopy() *CollectorRun {
	if in == nil {
		return nil
	}
	out := new(CollectorRun)
	in.DeepCopyInto(out)
	return out
}

func (in *CollectorRun) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}

func (in *CollectorRunList) DeepCopyInto(out *CollectorRunList) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]CollectorRun, len(in.Items))
		copy(out.Items, in.Items)
	}
}

func (in *CollectorRunList) DeepCopy() *CollectorRunList {
	if in == nil {
		return nil
	}
	out := new(CollectorRunList)
	in.DeepCopyInto(out)
	return out
}

func (in *CollectorRunList) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}
