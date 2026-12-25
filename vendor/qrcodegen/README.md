# QR Code generator (C)

The unmodified `qrcodegen.c` and `qrcodegen.h` files come from
[Project Nayuki's QR Code generator](https://github.com/nayuki/QR-Code-generator),
revision `9a217d443937f60cc56c1458c39a211d7f2d3af5`.

Both files contain the full MIT license and copyright notice. Preserve these
notices when updating or redistributing the sources.

The encoder is compiled into the plugin. It uses caller-supplied buffers and
the C standard library, without heap allocation or I/O. Image rendering and
PNG encoding use the plugin's existing GdkPixbuf dependency.

## License

Copyright (c) Project Nayuki. (MIT License)

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

The Software is provided "as is", without warranty of any kind, express or
implied, including but not limited to the warranties of merchantability,
fitness for a particular purpose and noninfringement. In no event shall the
authors or copyright holders be liable for any claim, damages or other
liability, whether in an action of contract, tort or otherwise, arising from,
out of or in connection with the Software or the use or other dealings in the
Software.
