# DMA-ProcessDump

DMA-ProcessDump is a C++ prototype that reconstructs a Windows executable image from a running process in a QEMU virtual machine. It reads guest memory from the Linux host through MemProcFS and rebuilds the image in Portable Executable (PE) format for offline analysis.

I built it for my 2025 computer science thesis at Constructor University. I wanted to answer two questions. When does observing memory from outside Windows give an analyst more information than conventional tools inside it? What does the analyst give up by working from a memory image?

## Why look outside the guest?

Static analysis starts with the executable on disk. It can reveal file structure, imports, strings, and disassembly, but a packed program may only make parts of its code and data available after it starts. Dynamic analysis can show how the program behaves, including which functions it calls and what changes while it runs. A debugger in the guest depends on the access Windows grants it. That dependence matters when kernel-level protections restrict process inspection or when the analyst has reason to distrust what the guest reports.

Virtual machine introspection gives the analyst a second point of observation. The host has a view of guest memory through the virtualization layer. The thesis discusses this alongside physical direct memory access (DMA). My experiment used a Fedora Linux host, QEMU, and a Windows 10 guest.

## From guest memory to a PE file

The prototype uses MemProcFS and its LeechCore QEMU backend to access guest memory. The C++ code takes a process name, reads the loaded executable image, and reconstructs the file layout for a PE parser or disassembler.

```mermaid
flowchart LR
    A[Windows process in QEMU] --> B[Host-side memory access through MemProcFS]
    B --> C[PE reconstruction in ExecutableDumper]
    C --> D[Reconstructed image for offline analysis]
```

Windows maps PE sections at virtual addresses, with layout and alignment that can differ from their positions in the disk file. Saving that memory range alone leaves a file whose section data may sit at offsets a PE parser does not expect. Reconstruction puts the recovered section data into a file layout the parser can interpret. This yields a snapshot of the loaded image, so the contents depend on what was resident and readable when the capture ran.

## Case study and result

I used Apex Legends, protected by Easy Anti-Cheat, as a case study in kernel-level anti-tamper. The thesis compares the limited process visibility of tools running inside the guest with what I was able to recover through the host. Rootkits motivated the broader research question because they can undermine the guest operating system as a source of evidence.

Figure 4.1 in the thesis documents an extraction of approximately **219 MB** from the protected process. That figure measures the amount of data recovered in one run. Code coverage and standalone execution of the reconstructed file remained unverified. The result applies to the application and VM setup used in the experiment.

## Trade-offs

| Approach | What it shows | Where it runs into limits |
| --- | --- | --- |
| Static analysis | Executable structure and code visible on disk | Packing can obscure runtime code. |
| In-guest debugging | Breakpoints, execution traces, and live program state | Access depends on the guest operating system. |
| Host-side memory inspection | Loaded executable bytes for offline inspection | It takes more setup and produces a snapshot that needs interpretation. |

I would use a debugger to answer questions about execution order or a specific call, and host-side inspection to recover a loaded image when guest-side visibility is limited. The two approaches answer different questions.

## Build and try it

The original setup uses a Linux host with huge pages, a Windows guest running under QEMU, and a QEMU Machine Protocol (QMP) socket. Configure the guest’s memory backend and socket as described in the [LeechCore QEMU device guide](https://github.com/ufrisk/LeechCore/wiki/Device_QEMU).

Install the MemProcFS build dependencies for your distribution, initialize the repository submodules, and build from the repository root.

```sh
git submodule update --init --recursive
make
```

To check the setup in your own VM, use a normal Windows process such as Explorer. Run the built `ExecutableDumper` binary from its output directory and use the socket path from your own QEMU configuration.

```sh
sudo ./ExecutableDumper -p explorer.exe -s /tmp/qmp-win10.sock
```

The [C++ source](ExecutableDumper/src/) lives under `ExecutableDumper/`. The root [Makefile](Makefile) builds the tool and its dependencies.

## Thesis

[Read the thesis (PDF)](docs/thesis.pdf)

*Comparing Direct Memory Access based process introspection for reconstructing Windows malware executables to conventional malware analysis*  
Avtandil Japaridze, BSc Computer Science, Constructor University, May 2025.

Chapter 2 covers static and dynamic analysis. Chapter 3 discusses anti-analysis techniques and rootkits. Chapter 4 describes the prototype and the case study, including the extraction in Figure 4.1. Chapter 5 discusses the trade-offs of host-side analysis.
