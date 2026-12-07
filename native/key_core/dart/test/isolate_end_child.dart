// Spawned by `isolate_end_test.dart` as an isolate group of its own, as the
// app's main isolate is the Flutter engine's: opens a session on a public
// test phrase, attaches the close at this isolate's end unless told not to,
// hands the session's number back, and ends when the test says so.
import 'dart:isolate';

import 'package:key_core/key_core.dart';

const _phrase = 'abandon abandon abandon abandon abandon abandon abandon '
    'abandon abandon abandon abandon about';

void main(List<String> args, SendPort reply) {
  final library = args.firstWhere((a) => a.startsWith('library='),
      orElse: () => 'library=');
  final path = library.substring('library='.length);
  final core = path.isEmpty ? KeyCore.bundled() : KeyCore.at(path);
  final session = core.open(_phrase);
  if (!args.contains('no-watch')) {
    core.closeAllWhenThisIsolateEnds();
    // A second call in the same isolate attaches nothing more.
    core.closeAllWhenThisIsolateEnds();
    if (!KeyCore.closesAllWhenThisIsolateEnds) throw StateError('not watched');
  }
  final go = ReceivePort();
  reply.send([session.handle, go.sendPort]);
  // The session is left open, as Back on Home left the wallet's.
  go.first.then((_) => go.close());
}
