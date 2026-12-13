
"""Background jobs for local image reads and indexing."""

from PyQt6.QtCore import QObject, QRunnable, QThreadPool, Qt, pyqtSignal, pyqtSlot


class _Signals(QObject):
    finished = pyqtSignal(int, object, str)


class _Job(QRunnable):
    def __init__(self, number, function):
        super().__init__()
        self.number = number
        self.function = function
        self.signals = _Signals()

    def run(self):
        try:
            self.signals.finished.emit(self.number, self.function(), "")
        except Exception as exc:
            self.signals.finished.emit(self.number, None, str(exc) or type(exc).__name__)


class Jobs(QObject):
    shared_pool=None
    def __init__(self, owner):
        super().__init__(owner)
        if Jobs.shared_pool is None:
            Jobs.shared_pool=QThreadPool()
            Jobs.shared_pool.setMaxThreadCount(3)
        self.pool=Jobs.shared_pool
        self.jobs = {}
        self.serial = 0
        self.loading=False
        self.pending_load=None

    def load_latest(self,function,callback):
        """One active image analysis per tab. Coalesce queued replacements."""
        if self.loading:
            self.pending_load=(function,callback)
            return
        self.loading=True
        def completed(result,error):
            self.loading=False
            pending,self.pending_load=self.pending_load,None
            if pending is None:
                callback(result,error)
            else:
                self.load_latest(*pending)
        self.start(function,completed)

    def start(self, function, callback):
        self.serial += 1
        job = _Job(self.serial, function)
        job.signals.finished.connect(self._receive, Qt.ConnectionType.QueuedConnection)
        self.jobs[self.serial] = (job, callback)
        self.pool.start(job)

    @pyqtSlot(int, object, str)
    def _receive(self, number, result, error):
        _, callback = self.jobs.pop(number)
        callback(result, error)
