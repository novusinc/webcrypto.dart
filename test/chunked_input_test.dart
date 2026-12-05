// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

/// The native streams copy their input into a 4 KiB buffer. These tests hand
/// them every shape a `List<int>` takes, in chunks on both sides of that size,
/// and expect what the same bytes give as one `Uint8List`.
@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:webcrypto/webcrypto.dart';

final _bytes = Uint8List.fromList(
  List<int>.generate(40000, (i) => (i * 7 + i ~/ 251) & 0xff),
);

const _sizes = [1, 4095, 4096, 4097, 0, 8193, 13, 12345];

final _shapes = <String, List<int> Function(Uint8List part)>{
  'views into a larger buffer': (part) => part,
  'growable lists': (part) => List<int>.of(part),
  'signed bytes': (part) => Int8List.sublistView(part),
  'integers wider than a byte': (part) => [for (final b in part) b + 0x100],
};

Stream<List<int>> _chunks(
  Uint8List bytes,
  List<int> Function(Uint8List part) shape,
) async* {
  var at = 0;
  for (var i = 0; at < bytes.length; i++) {
    final end = (at + _sizes[i % _sizes.length]).clamp(0, bytes.length);
    yield shape(Uint8List.sublistView(bytes, at, end));
    at = end;
  }
}

Future<List<int>> _collect(Stream<Uint8List> stream) =>
    stream.expand((chunk) => chunk).toList();

void main() {
  test(
    'SHA-256 of a million "a", in uneven chunks, is the NIST vector',
    () async {
      final data = Uint8List(1000000)..fillRange(0, 1000000, 0x61);
      final digest = await Hash.sha256.digestStream(
        _chunks(data, (part) => part),
      );
      expect(
        digest.map((b) => b.toRadixString(16).padLeft(2, '0')).join(),
        'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0',
      );
    },
  );

  for (final MapEntry(key: name, value: shape) in _shapes.entries) {
    group(name, () {
      test('SHA-256', () async {
        expect(
          await Hash.sha256.digestStream(_chunks(_bytes, shape)),
          await Hash.sha256.digestBytes(_bytes),
        );
      });

      test('HMAC', () async {
        final key = await HmacSecretKey.importRawKey(
          Uint8List(32),
          Hash.sha256,
        );
        expect(
          await key.signStream(_chunks(_bytes, shape)),
          await key.signBytes(_bytes),
        );
      });

      test('AES-CTR', () async {
        final key = await AesCtrSecretKey.importRawKey(Uint8List(32));
        final counter = Uint8List(16);
        expect(
          await _collect(
            key.encryptStream(_chunks(_bytes, shape), counter, 64),
          ),
          await key.encryptBytes(_bytes, counter, 64),
        );
      });

      test('AES-CBC', () async {
        final key = await AesCbcSecretKey.importRawKey(Uint8List(32));
        final iv = Uint8List(16);
        expect(
          await _collect(key.encryptStream(_chunks(_bytes, shape), iv)),
          await key.encryptBytes(_bytes, iv),
        );
      });
    });
  }
}
