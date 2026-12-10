#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-3.0-or-later
"""Takes the screenshots in data/screenshots.

Each screenshot runs Sésame in demo mode, built in _flatpak by
flatpak-builder, in a headless GNOME Shell on a private D-Bus session with
settings of its own: the desktop and its settings are left alone, and the
app can reach no USB key and no smart card service. Keys are pressed through the shell's remote desktop interface.

Needs gnome-shell, dbus-run-session and PyGObject on the host.
"""

import os
import signal
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(REPO, 'data', 'screenshots')

# name: (color scheme, steps). A step is ('key', keysym), ('type', text)
# or ('wait', seconds); the window is taken after the last one.
SCENARIOS = {
    'main': ('default', []),
    'passkeys': ('default', [('key', 'Tab')] * 3 + [
        ('key', 'Return'), ('wait', 1.5), ('type', '123456'), ('key', 'Return'), ('wait', 2.5)]),
    'change-pin': ('default', [('key', 'Tab'), ('key', 'Return'), ('wait', 1.5)]),
}

# The shell lets only these names take screenshots. On a private bus,
# nothing else holds them.
SCREENSHOT_NAMES = (
    'org.gnome.Screenshot',
    'org.freedesktop.impl.portal.desktop.gnome',
    'org.freedesktop.impl.portal.desktop.gtk',
    'org.gnome.SettingsDaemon.MediaKeys',
)


def main():
    os.makedirs(OUT, exist_ok=True)
    for name in sys.argv[1:] or SCENARIOS:
        # Everything a scenario starts shares its process group, so that a
        # stuck one can be stopped whole.
        run = subprocess.Popen(['dbus-run-session', '--', sys.executable, '-I', __file__, '--scenario', name],
                               start_new_session=True)
        try:
            if run.wait(120) != 0:
                sys.exit(f'could not take {name}')
        except subprocess.TimeoutExpired:
            os.killpg(run.pid, signal.SIGKILL)
            sys.exit(f'{name} took too long')
        print(f'data/screenshots/{name}.png')


def scenario(name):
    import gi
    gi.require_version('Gdk', '4.0')
    from gi.repository import Gdk, Gio, GLib

    scheme, steps = SCENARIOS[name]
    bus = Gio.bus_get_sync(Gio.BusType.SESSION)

    def call(name, path, interface, method, args=None):
        return bus.call_sync(name, path, interface, method, args, None, 0, 20000, None)

    def dbus(method, args):
        return call('org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus', method, args)

    with tempfile.TemporaryDirectory() as config:
        settings = os.path.join(config, 'glib-2.0', 'settings')
        os.makedirs(settings)
        with open(os.path.join(settings, 'keyfile'), 'w') as keyfile:
            keyfile.write("[org/gnome/shell]\nwelcome-dialog-last-shown-version='999'\n\n"
                          '[org/gnome/desktop/interface]\nenable-animations=false\n')
        shell = subprocess.Popen(
            ['gnome-shell', '--headless', '--no-x11', '--wayland-display=sesame-screenshots',
             '--virtual-monitor', '1600x1100'],
            env=dict(os.environ, GSETTINGS_BACKEND='keyfile', XDG_CONFIG_HOME=config),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(300):
                if all(dbus('NameHasOwner', GLib.Variant('(s)', (n,)))[0]
                       for n in ('org.gnome.Shell.Screenshot', 'org.gnome.Mutter.RemoteDesktop')):
                    break
                time.sleep(0.1)
            else:
                sys.exit('GNOME Shell did not start')
            time.sleep(2)
            for allowed in SCREENSHOT_NAMES:
                dbus('RequestName', GLib.Variant('(su)', (allowed, 4)))

            session = call('org.gnome.Mutter.RemoteDesktop', '/org/gnome/Mutter/RemoteDesktop',
                           'org.gnome.Mutter.RemoteDesktop', 'CreateSession')[0]

            def remote(method, args=None):
                call('org.gnome.Mutter.RemoteDesktop', session, 'org.gnome.Mutter.RemoteDesktop.Session', method, args)

            def press(key):
                keysym = Gdk.keyval_from_name(key)
                for pressed in (True, False):
                    remote('NotifyKeyboardKeysym', GLib.Variant('(ub)', (keysym, pressed)))
                time.sleep(0.25)

            remote('Start')
            press('Escape')  # leave the overview the shell starts in

            env = dict(os.environ, WAYLAND_DISPLAY='sesame-screenshots')
            env.pop('DISPLAY', None)
            app = subprocess.Popen(
                ['flatpak', 'build', '--with-appdir', '--env=SESAME_DEMO=1', '--env=LANG=en_US.UTF-8',
                 f'--env=ADW_DEBUG_COLOR_SCHEME={scheme}', '--env=GTK_A11Y=none', '--socket=wayland',
                 '--share=ipc', '--socket=session-bus',
                 # The demo mode opens nothing, but flatpak build would let the
                 # app reach every USB key and the smart card service: shut both.
                 '--nodevice=all', '--nosocket=pcsc', '_flatpak', 'sesame'],
                cwd=REPO, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                time.sleep(6)
                for kind, value in steps:
                    if kind == 'key':
                        press(value)
                    elif kind == 'type':
                        for character in value:
                            press(character)
                    else:
                        time.sleep(value)
                path = os.path.join(OUT, f'{name}.png')
                taken = call('org.gnome.Shell.Screenshot', '/org/gnome/Shell/Screenshot', 'org.gnome.Shell.Screenshot',
                             'ScreenshotWindow', GLib.Variant('(bbbs)', (True, False, False, path)))[0]
                if not taken:
                    sys.exit(f'could not take {name}')
            finally:
                stop(app)
        finally:
            stop(shell)


def stop(process):
    process.terminate()
    try:
        process.wait(10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


if __name__ == '__main__':
    if sys.argv[1:2] == ['--scenario']:
        scenario(sys.argv[2])
    else:
        main()
