# Advanced Security Telemetry(AST) also known as XDR.

## Overview

Advanced Security Telemetry is a feature that collects detailed security relevant information about the system. It primarily uses eBPFs to collect information about process lifecycle and network activity. At some later time we'll likely add telemetry for file related activities. The feature also depends on some userspace interaction from

 * device policy manager for enabling/disabling the feature, act as a sink for the telemetry events (which ultimately get sent to the DPC that is the device controller)
* Package manager for sending over information everytime an app process starts so that the feature can fill out APK hashes etc..

## Detailed Design

An `AdvancedSecurityTelemetryManagerInternal` class serves as the main interaction point between the rest of system server and the advanced security telemetry feature. This is done to provide code isolation and clear ownership boundaries between different teams working on the feature.

The enablement/disablement lifecycle looks something like this

AMAPI---Enable/disable-->CloudDPC(DC)--enable/disable-->DPMS--enable/disable-->AdvancedSecurityTelemetryManagerInternal

When enabled Advanced Security Telemetry (AST) loads a native library that we also author. This library is written in Rust and handles the lower level bits of interacting with the various eBPFs. This interaction includes attaching network cgroup eBPFs, writing to various eBPF maps, reading from eBPF maps and reading from eBPF ring buffers.  Then the AST manager creates a thread and that thread starts the native library main routine. The AST manager then calls back into the DPMS internal interface to register a telemetry source. It'll pass in a callback that will allow DPMS to pull data from AST (This bit of code is being written by another team so we shouldn't write this but rather wait for them to write something. When they have something suitable I'll come back into this document and update details).

### The Native library

The native library the the AST manager loads is written entirely in Rust. It uses eBPF to provide information for the two of the three supported event types, process events and network events. The loading of the eBPF programs might need to be done by the bpfloader process and for process events bpfloader will also attach the process programs. For network events, since we depend on "cgroup" type programs, we'll need to attach the programs ourselves. bpfloader is incapable of attaching cgroup programs by itself.


#### Native library to AST Manager communication
AST Manager is written in Java and the native library is written in Rust, so we have to address the issue of passing data across the language boundary. Since both run in the same process (`system_server`), we can use JNI call parameters and Direct Byte Buffers to pass data efficiently without the overhead of IPC or `memfd` syscalls.

The information passed between the two includes:

* From Java->Rust: AppProcessStart information (serialized Flatbuffer bytes).
* From Java->Rust: Shutdown signal (triggered via JNI, implemented using a pipe/eventfd).
* From Rust->Java: FetchEvents - Fetch buffered events encoded as [flatbuffer/security_telemetry.fbs](flatbuffers) using a Direct Byte Buffer.

##### App Process Start Information

When fully filling out the `table AppProcess` flatbuffer message, we need more information about the app process than our eBPF process programs can tell us. We rely on information provided by the package manager. This information includes package names, pid, selinux information, the SHA256 of the APK, and the location of the APK.

This information is serialized into a Flatbuffer on the Java side and passed to the native library as a standard byte array (`byte[]`) via a JNI call. The native library code joins this information with the information provided by the process eBPFs to properly create a `union Process` flatbuffer message.

#### Shutdown signal

Since the native library runs in a loop (reading events from eBPF programs or generating heartbeat events), we need a way to safely break this loop and exit the native code.

To support this:
* During initialization, the native library creates a pipe (or `eventfd`).
* The native main loop uses `poll` or `epoll` to wait for events on both the eBPF ring buffer file descriptors and the shutdown pipe file descriptor.
* When the AST Manager calls `nativeStop()`, the JNI implementation writes a byte to the shutdown pipe.
* The native loop wakes up, detects the shutdown signal, detaches eBPF programs, cleans up resources, and exits.

#### FetchEvents

This allows the AST wrapper to pull events from the native library. The events are encoded as a batched message (see [flatbuffer/security_telemetry.fbs](flatbuffers)).

To avoid data copying:
* The native library allocates memory for the serialized Flatbuffer batch.
* It returns this memory to Java as a `java.nio.ByteBuffer` (Direct Byte Buffer) containing the address and length of the Rust-allocated buffer.
* Once Java processes the events, it must call `nativeReleaseEventsBuffer()` to allow the native library to free the allocated memory.

### JNI Interface Definition

The JNI boundary is defined by the following native methods in Java:

```java
package com.android.server.security.telemetry;

import java.nio.ByteBuffer;

class AdvancedSecurityTelemetryJni {
    // Starts the native telemetry loop.
    static native boolean nativeStart();

    // Signals the native loop to shut down. Non-blocking.
    static native void nativeStop();

    // Sends serialized AppProcessStart flatbuffer data.
    static native void nativeSendAppProcessStart(byte[] serializedData);

    // Pulls buffered events. Returns a Direct ByteBuffer pointing to native memory.
    static native ByteBuffer nativeFetchEvents();

    // Frees the native memory associated with the ByteBuffer returned by nativeFetchEvents.
    static native void nativeReleaseEventsBuffer(ByteBuffer buffer);
}
```




### The system server interface:  AdvancedSecurityTelemetryManagerInternal

`AdvancedSecurityTelemetryManagerInternal` is the interface in which `DevicePolicyManager` (or any other service resident in the system server) interacts with the Advanced Security Telemetry feature. This class is a Java pure abstract base class and supports the following functionality

`IsEnabled` answers the question on whether or not the system is currently collecting and reporting advanced security telemetry. It has no failure mode and so it won't throw an exception.

`setAdvancedSecurityTelemetryEnabled` This enables or disables advanced security telemetry. It takes a boolean, `enabled`. It fails if the device is not a DO device, the caller is not a device controller, if security logging is not enabled, or if network logging is not enabled. It throws a `SecurityException` if the caller lacks permissions, and an `IllegalStateException` if the prerequisite logging modes are not enabled.

Additionally, AST is dependent on both security logging and network logging. If either of these prerequisite logging features is disabled at any point, AST will also be disabled.


