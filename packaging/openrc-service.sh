#!/sbin/openrc-run

name="@SERVICE@"
description="Usque Gateway @SERVICE@ subsystem"
command="/usr/local/bin/usque-gateway"
command_user="root"

depend() {
    need usque-supervisor
@DEPENDENCIES@
}

start() {
    ebegin "Starting @SERVICE@"
    "$command" service start "@SERVICE@"
    eend $?
}

stop() {
    ebegin "Stopping @SERVICE@"
    "$command" service stop "@SERVICE@"
    eend $?
}

restart() {
    ebegin "Restarting @SERVICE@"
    "$command" service restart "@SERVICE@"
    eend $?
}

status() {
    "$command" service status "@SERVICE@"
}
