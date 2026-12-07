// Compiled ahead of time by `native/key_core/tool/check_isolate_end_aot.sh`,
// as the app's release build compiles this package: the end of an isolate
// that called `KeyCore.closeAllWhenThisIsolateEnds` closes every session the
// core holds — and nothing closes them while that isolate lives
// (5 December 2026, docs/MEMORY_RESIDUE.md#tenth).
//
// `test/isolate_end_test.dart` holds the same under JIT and cannot see this:
// the AOT compiler drops a static nobody reads, and the first release build
// lost the finalizer that way while every JIT test passed. Garbage is made in
// the helper isolate so that collections run while it lives, as they do in
// the app; a finalizer nothing holds is collected by them and runs nothing.
//
// Prints what held and exits 0, or names each failure and exits 1. Uses the
// public BIP-39 test phrase; no network.
import 'dart:io';
import 'dart:isolate';

import 'package:key_core/key_core.dart';

const _phrase = 'abandon abandon abandon abandon abandon abandon abandon '
    'abandon abandon abandon abandon about';
const _evm = "m/44'/60'/0'/0/0";

bool _answers(KeyCore core, int handle) {
  try {
    core.borrow(handle).secp256k1PublicKey(_evm);
    return true;
  } on KeyCoreException catch (e) {
    if (e.refusal != KeyCoreRefusal.handle) rethrow;
    return false;
  }
}

/// Opens a session in a helper isolate, attaches the watch there when told,
/// makes garbage, and answers the session's number and whether it still
/// answered after the collections — before that isolate ended.
Future<(int, bool)> _leaveOneOpen({required bool watch}) =>
    Isolate.run(() {
      final core = KeyCore.bundled();
      final handle = core.open(_phrase).handle;
      if (watch) core.closeAllWhenThisIsolateEnds();
      var sink = 0;
      for (var i = 0; i < 2000; i++) {
        final garbage = List<int>.filled(100000, i);
        sink ^= garbage[i % garbage.length];
      }
      return (handle + (sink & 0), _answers(core, handle));
    });

/// Whether [handle] stops answering within [limit]: an isolate's exit and
/// the end of [Isolate.run]'s future are not ordered with this side.
Future<bool> _closesWithin(KeyCore core, int handle, Duration limit) async {
  final until = DateTime.now().add(limit);
  while (DateTime.now().isBefore(until)) {
    if (!_answers(core, handle)) return true;
    await Future<void>.delayed(const Duration(milliseconds: 50));
  }
  return !_answers(core, handle);
}

Future<void> main() async {
  final core = KeyCore.bundled();
  final failures = <String>[];
  core.closeAll();

  // The control: nothing attached, the session outlives its isolate — or
  // the check below would prove nothing.
  final (control, _) = await _leaveOneOpen(watch: false);
  if (await _closesWithin(core, control, const Duration(seconds: 2))) {
    failures.add('control: a session closed with its isolate though nothing '
        'was attached');
  }
  core.closeAll();

  final (watched, openWhileItLived) = await _leaveOneOpen(watch: true);
  if (!openWhileItLived) {
    failures.add('the watch was collected while its isolate lived: the '
        'session closed early');
  }
  if (!await _closesWithin(core, watched, const Duration(seconds: 10))) {
    failures.add("the isolate's end left its session open: the finalizer "
        'was lost');
  }
  final left = core.closeAll();
  if (left != 0) failures.add('$left session(s) left after the isolate ended');

  if (failures.isEmpty) {
    stdout.writeln('isolate end (AOT): open while the isolate lived, closed '
        'at its end; control held');
  } else {
    for (final failure in failures) {
      stderr.writeln('FAIL: $failure');
    }
  }
  exit(failures.isEmpty ? 0 : 1);
}
