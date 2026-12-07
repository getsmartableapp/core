// The end of the isolate that attached `KeyCore.closeAllWhenThisIsolateEnds`
// closes every session the core holds (5 December 2026,
// `kc_close_all_at_isolate_end`): on Android, Back on Home with the wallet
// open ended the Flutter engine, the process lived on, and the seed and every
// key stayed in the core under the next unlock screen
// (docs/MEMORY_RESIDUE.md#tenth).
//
// Under JIT, as `dart test` runs. The app's release build is compiled ahead
// of time, which drops a static nobody reads: `tool/check_isolate_end_aot.sh`
// holds the same compiled that way, and the last test here that the statics
// it needs are marked to be kept.
//
// Each test spawns `isolate_end_child.dart` as an isolate group of its own in
// this process — the same core, whose sessions are the process's — and asks
// this side whether the session it left open still answers after that group
// is gone. A child that attaches nothing is the control: its session must
// outlive it, or the first test would prove nothing. Suites run one at a
// time (`dart_test.yaml`): a close of everything here would close another
// suite's sessions, which live in the same process.
import 'dart:io';
import 'dart:isolate';

import 'package:key_core/key_core.dart';
import 'package:test/test.dart';

const _evm = "m/44'/60'/0'/0/0";

void main() {
  final named = Platform.environment['KEY_CORE_LIBRARY'];
  final library = named != null && named.isNotEmpty ? named : '';
  final core = library.isEmpty ? KeyCore.bundled() : KeyCore.at(library);

  bool answers(int handle) {
    try {
      core.borrow(handle).secp256k1PublicKey(_evm);
      return true;
    } on KeyCoreException catch (e) {
      if (e.refusal != KeyCoreRefusal.handle) rethrow;
      return false;
    }
  }

  /// Runs the child, checks its session answers while it lives, lets it end,
  /// and returns the session's number once it is gone.
  Future<int> leaveOneOpen({required bool watch}) async {
    final reply = ReceivePort();
    final exit = ReceivePort();
    await Isolate.spawnUri(
      File('test/isolate_end_child.dart').absolute.uri,
      ['library=$library', if (!watch) 'no-watch'],
      reply.sendPort,
      onExit: exit.sendPort,
    );
    final message = await reply.first as List<Object?>;
    final handle = message[0] as int;
    expect(answers(handle), isTrue, reason: 'open while its isolate lives');
    (message[1] as SendPort).send(null);
    await exit.first;
    return handle;
  }

  /// Whether [handle] stops answering within [limit]: the exit message and
  /// the group's shutdown, which runs the finalizer, are not ordered.
  Future<bool> closesWithin(int handle, Duration limit) async {
    final until = DateTime.now().add(limit);
    while (DateTime.now().isBefore(until)) {
      if (!answers(handle)) return true;
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    return !answers(handle);
  }

  setUp(() => core.closeAll());
  tearDown(() => core.closeAll());

  test('its end closes the session it left open', () async {
    final handle = await leaveOneOpen(watch: true);
    expect(await closesWithin(handle, const Duration(seconds: 10)), isTrue);
    expect(core.closeAll(), 0);
  });

  test('without it, the session outlives the group (the control)', () async {
    final handle = await leaveOneOpen(watch: false);
    expect(await closesWithin(handle, const Duration(seconds: 2)), isFalse);
    expect(core.closeAll(), 1);
  });

  test('the statics holding the watch are kept in a compiled-ahead build', () {
    // Nothing in the app reads the finalizer's static, and the AOT compiler
    // drops a static nobody reads: the first release build lost the
    // finalizer so, and closed nothing at the engine's end.
    final source = File('lib/key_core.dart').readAsStringSync();
    for (final field in [
      'static NativeFinalizer? _isolateEndFinalizer;',
      'static _IsolateEndWatch? _isolateEndWatch;',
    ]) {
      expect(source, contains("@pragma('vm:entry-point')\n  $field"),
          reason: field);
    }
  });
}
