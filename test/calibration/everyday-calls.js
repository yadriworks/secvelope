// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Prints the everyday corpus's calls for the project root given as the only
// argument, as JSON. test/calibration/corpus4.js runs it with TMPDIR and HOME
// set to a simulated machine's folders, since the corpus names the temp and
// home folders through os.tmpdir() and os.homedir().
const { everyday } = require('../gate/fixtures/everyday-corpus');

if (require.main === module) process.stdout.write(JSON.stringify(everyday(process.argv[2])));
